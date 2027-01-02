# Stats and metrics names

Every stat MicroProxy keeps with metrics on, by name, type and meaning, under Envoy's names where
Envoy has them. Use this page to write dashboards and alerts; [Metrics, Prometheus and
statsd](../observability/metrics.md) explains how to turn metrics on, how names become Prometheus
labels, and how clusters are chosen.

`<name>` is the proxy's name (`--name`, `withName`), `<address>` the listener's address
(`0.0.0.0_8080`), `<cluster>` the cluster ([Clusters and
cardinality](../observability/metrics.md#clusters-and-cardinality)), and `<backend>` a reverse
tunnel's backend, bounded as clusters are (`--stats-max-clusters`; past it, `other`).

<div class="mp-explorer-source" markdown data-search="Search stats, such as overflow or p99">

## HTTP, listener, cluster and server stats

| stat | type | meaning |
|---|---|---|
| `http.<name>.downstream_rq_total` | counter | requests from clients (a `CONNECT` is one request, until its tunnel closes) |
| `http.<name>.downstream_rq_active` | gauge | requests in progress |
| `http.<name>.downstream_rq_1xx` ... `_5xx` | counter | responses by class (tag `envoy_response_code_class`) |
| `http.<name>.downstream_rq_time` | histogram | from a request's first byte to its response's last |
| `http.<name>.downstream_rq_http1_total`, `_http2_total`, `_http3_total` | counter | requests by protocol |
| `http.<name>.downstream_rq_rx_reset` / `_tx_reset` | counter | requests the client reset (`DR`) / the proxy reset or cut off after its response started |
| `http.<name>.downstream_rq_too_large` | counter | requests the proxy answered `413` |
| `http.<name>.downstream_rq_head_timeout` | counter | HTTP/1 request heads that exceeded their total deadline and received `408` |
| `http.<name>.downstream_rq_timeout` | counter | requests whose whole request did not arrive within `request_timeout`: answered `408` (`request_overall_timeout`), or reset if the response had started ([request and stream timeouts](../guides/protocol-policies.md#request-and-stream-timeouts)) |
| `http.<name>.downstream_rq_idle_timeout` | counter | HTTP/2 and HTTP/3 requests whose client sent nothing of the body for `stream_idle_timeout`: answered `408` (`SI`, `stream_idle_timeout`), or reset if the response had started |
| `http.<name>.downstream_rq_max_duration_reached` | counter | exchanges ended for exceeding `max_stream_duration`: answered `408` (`DT`, `max_duration_timeout`), or reset if the response had started; `CONNECT`s and SOCKS requests not answered within it count too ([max_stream_duration](../guides/protocol-policies.md#max_stream_duration)) |
| `http.<name>.downstream_rq_too_many_headers` | counter | requests answered `431` for more than `max_headers_count` header fields, on every protocol ([Header limits](../guides/protocol-policies.md#header-limits)) |
| `http.<name>.downstream_rq_headers_with_underscores_dropped`, `_rejected` | counter | request header and trailer fields with an underscore in the name removed, one per field (`drop_header`) / requests answered `400` for one (`reject_request`) |
| `http.<name>.downstream_rq_failed_path_normalization` | counter | requests [path normalization](../guides/reverse-proxy.md#path-normalization) answered `400`: a target with `#`, an escaped slash with `reject`, or with `normalize_path` a target with no path or a path with `%00` |
| `http.<name>.downstream_rq_redirected_with_normalized_path` | counter | requests answered `307` to their path with its escaped slashes unescaped (`redirect`) |
| `http.<name>.rq_direct_response` | counter | requests a reverse proxy's route [answered itself](../guides/reverse-proxy.md#answer-without-a-server), with a redirect or a fixed response |
| `http.<name>.jwt_authn.allowed`, `.denied` | counter | requests whose route asks for a [token](../guides/jwt.md): let through, and refused |
| `http.<name>.jwt_authn.jwks_fetch_success`, `.jwks_fetch_failed` | counter | key sets fetched, and fetches that failed or gave no usable key |
| `http.<name>.jwt_authn.jwt_cache_hit`, `.jwt_cache_miss` | counter | tokens known to be genuine from before, and those that had to be looked at |
| `http.<name>.jwt_authn.rate_limited` | counter | MicroProxy's: tokens not checked, as they had to wait too long for their turn |
| `http.<name>.jwt_authn.jwks_age_seconds` | gauge | MicroProxy's: seconds since a provider's keys were last fetched, of the one that waits longest |
| `http.<name>.jwt_authn.cors_preflight_bypassed` | counter | CORS preflights let through without a token |
| `http.<name>.downstream_rq_loop_detected` | counter | MicroProxy's: requests answered `508` because their `Via` already named this proxy ([Security](../security.md#loops-trace-and-max-forwards)) |
| `http.<name>.downstream_rq_trace_refused` | counter | MicroProxy's: `TRACE` requests answered `405` because `allow_trace` is off |
| `http.<name>.downstream_rq_max_forwards_answered` | counter | MicroProxy's: `TRACE` and `OPTIONS` requests with `Max-Forwards: 0` that the proxy answered itself |
| `http.<name>.downstream_rq_protected_header_kept`, `downstream_rs_protected_header_kept` | counter | MicroProxy's: `Connection` tokens in requests, and in responses, that named a [protected header](../security.md#connection-tokens-and-protected-headers) the message has; the header was kept |
| `http.<name>.downstream_rq_chunked_length` | counter | MicroProxy's: HTTP/1.1 requests with both `Transfer-Encoding` and `Content-Length` accepted by `--allow-chunked-length` (a request smuggling signal) |
| `http.<name>.downstream_rq_response_flag.<flag>` | counter | MicroProxy's: requests that ended with a 4xx or 5xx response, or none, by [response flag](response-flags.md#response-flags-and-details) (tag `microproxy_response_flag`: `UF`, `UT`, `DC`, ...) |
| `http.<name>.downstream_cx_total`, `_active` | counter, gauge | client connections (TCP, and QUIC connections of the HTTP/3 listener) |
| `http.<name>.downstream_cx_http1_total`, `_http2_total`, `_http3_total` | counter | connections by the protocols they carried (once each) |
| `http.<name>.downstream_cx_ssl_total` | counter | connections that completed a TLS handshake (TLS listener or interception) |
| `http.<name>.downstream_cx_destroy`, `_destroy_remote`, `_destroy_local` | counter | connections closed: by the client, or by the proxy (timeouts, `Connection: close`, stopping) |
| `http.<name>.downstream_cx_max_requests_reached`, `_max_duration_reached` | counter | client connections closed (`Connection: close`, GOAWAY) after `max_requests_per_connection` requests / after `max_connection_duration`; a connection counts once, under what first told it to go away (this, or `downstream_cx_drain_close`) ([connection lifetime](../guides/protocol-policies.md#connection-lifetime)) |
| `http.<name>.downstream_cx_length_ms` | histogram | how long connections were open |
| `http.<name>.downstream_cx_rx_bytes_total`, `_tx_bytes_total` | counter | bytes read from / written to clients (decrypted, over TLS; HTTP/1 and HTTP/2) |
| `config_reload.attempt`, `.success`, `.failure` | counter | MicroProxy's: [reloads of the configuration file](../guides/reloading.md) / those that were applied or found nothing changed / those refused, with nothing changed. With `--config` only |
| `config_reload.pending` | gauge | MicroProxy's: 1 while the last reload was refused, so that what the files say is not in use: a login you took out may still be let in. `/config_dump` has the reason (`last_reload`). With `--config` only |
| `config_reload.incomplete` | gauge | MicroProxy's: how many things the last reload that was taken could not do or close, such as a tunnel that did not end in time; 0 after one that did all. `/config_dump` names them (`reload_incomplete`), and asking for a reload tries again. With `--config` only |
| `config_reload.version` | gauge | MicroProxy's: the number of the settings in use, 1 for those of the start; each applied reload, from the file or from Java, adds one. With `--config` only |
| `listener.<address>.downstream_cx_total`, `_active`, `_destroy` | counter, gauge | the TCP listener's connections |
| `listener.<address>.downstream_pre_cx_active` | gauge | connections not yet past the PROXY header, the TLS listener's handshake or protocol detection |
| `listener.<address>.ssl.handshake`, `ssl.connection_error` | counter | TLS handshakes with clients that succeeded / failed (the TLS listener and intercepted sessions) |
| `listener.<address>.ssl.certificate_reload_success`, `ssl.certificate_reload_failure` | counter | changed certificate files of the TLS listener [taken in use](../guides/forward-proxy.md#renewed-certificates) / that could not be used, so that what they held before stays, once for each reason |
| `listener.<address>.downstream_cx_overflow` | counter | connections closed as accepted, before any read, because the proxy held `global_downstream_max_connections` already, or their [memory](../security.md#client-connection-limits) was in use; tunnels in HTTP/2 and HTTP/3 streams answered `503`; not in `downstream_cx_total` |
| `listener.<address>.downstream_cx_overflow_per_client` | counter | MicroProxy's: connections closed as accepted because their client held `max_connections_per_client` already, or its share of the memory |
| `listener.<address>.downstream_cx_evicted` | counter | MicroProxy's: idle connections of clients without a login that were closed for another client's, with [no place left](../security.md#a-clients-share) |
| `listener.<address>.accept_failed` | counter | MicroProxy's: failures to accept a connection, on any port for clients or agents, as when no file descriptor is left. `/ready` is `503 NOT_ACCEPTING` meanwhile |
| `listener.<address>.downstream_quic_handshakes_dropped` | counter | MicroProxy's: first packets of HTTP/3 clients dropped, as too many [handshakes](../guides/http3.md#limits) were under way |
| `listener.<address>.downstream_cx_overload_reject` | counter | connections closed as accepted, before any read, by the [overload manager](../guides/overload-manager.md#actions-in-the-data-path)'s `reject_incoming_connections` (TCP, and QUIC connections of the HTTP/3 listener) |
| `cluster.<cluster>.upstream_cx_total`, `_active` | counter, gauge | connections to servers or chained proxies |
| `cluster.<cluster>.upstream_cx_connect_fail`, `_connect_timeout` | counter | connection attempts that failed (TCP, TLS, a chained proxy's refusal) / timed out. One that a request's [`max_stream_duration`](../guides/protocol-policies.md#max_stream_duration) cut short counts in both |
| `cluster.<cluster>.upstream_cx_other_address` | counter | MicroProxy's: connections made to another address of the name than its first ([names with several addresses](../guides/upstream-resilience.md#names-with-several-addresses)) |
| `cluster.<cluster>.upstream_cx_connect_ms` | histogram | TCP connect time (QUIC: the handshake) |
| `cluster.<cluster>.upstream_cx_http1_total`, `_http2_total`, `_http3_total` | counter | connections by protocol (a chained proxy's HTTP/2 connections carry its tunnels and requests as streams: [HTTP/2 to chained proxies](../guides/chained-proxies.md#http2-to-chained-proxies)) |
| `cluster.<cluster>.upstream_cx_destroy`, `_destroy_local`, `_destroy_remote`, `upstream_cx_length_ms` | counter, histogram | connections closed, by whom, and how long they were open |
| `cluster.<cluster>.upstream_cx_pool_overflow` | counter | requests refused for want of a pooled connection (`UO`) |
| `cluster.<cluster>.upstream_cx_max_requests`, `upstream_cx_max_duration_reached` | counter | connections retired after `upstream_max_requests_per_connection` requests / at `upstream_max_connection_duration`, each counted once ([upstream connection limits](../guides/forward-proxy.md#upstream-connection-limits)) |
| `cluster.<cluster>.upstream_cx_overflow` | counter | connections refused by an upstream's `max_connections` [circuit breaker](../guides/upstream-resilience.md#circuit-breakers) (`UO`) |
| `cluster.<cluster>.upstream_rq_pending_overflow` | counter | requests refused by an upstream's `max_pending_requests` or `max_requests` circuit breaker (`UO`) |
| `cluster.<cluster>.upstream_rq_retry_overflow` | counter | retries refused by an upstream's `max_retries` circuit breaker or by the retry policy's [retry budget](../guides/upstream-resilience.md#retry-budget) (`UO`) |
| `cluster.<cluster>.circuit_breakers.default.cx_open`, `rq_pending_open`, `rq_open`, `rq_retry_open` | gauge | 1 while an upstream of the cluster is at its `max_connections`, `max_pending_requests`, `max_requests` or `max_retries` threshold, else 0 (`rq_retry_open` also while a [retry budget](../guides/upstream-resilience.md#retry-budget), which overrides `max_retries`, has more retries in progress) |
| `cluster.<cluster>.upstream_rq_total`, `_active` | counter, gauge | requests sent to the cluster (each attempt) |
| `cluster.<cluster>.upstream_rq_1xx` ... `_5xx`, `upstream_rq_time` | counter, histogram | the server's responses by class, and request time |
| `cluster.<cluster>.upstream_rq_retry`, `_timeout`, `_rx_reset` | counter | requests sent again: after a [stale keep-alive connection](../guides/forward-proxy.md#when-a-server-closes-a-kept-connection), a stream the server or a relay's agent left unprocessed (`GOAWAY`, `REFUSED_STREAM`) or a `421` on a coalesced HTTP/2 connection (none of which takes a `max_retries` slot), or by the [retry policy](../guides/upstream-resilience.md#retry-policy); that timed out (`UT`); that the server reset or cut off (`UR`, `UC`). That the client gives a request up (`DR`, `DC`) counts as none of them |
| `cluster.<cluster>.upstream_rq_retry_success` | counter | retried requests whose last attempt got a response the retry policy let through |
| `cluster.<cluster>.upstream_rq_retry_limit_exceeded` | counter | requests the retry policy would have retried again, with no retry left (`URX`) |
| `cluster.<cluster>.outlier_detection.ejections_active` | gauge | upstreams of the cluster that [outlier detection](../guides/upstream-resilience.md#outlier-detection) has ejected now (only with outlier detection on, as are the next) |
| `cluster.<cluster>.outlier_detection.ejections_enforced_total`, `ejections_enforced_consecutive_5xx`, `ejections_enforced_consecutive_gateway_failure`, `ejections_enforced_success_rate`, `ejections_enforced_failure_percentage` | counter | ejections made: all of them, and by why |
| `cluster.<cluster>.outlier_detection.ejections_detected_consecutive_5xx`, `ejections_detected_consecutive_gateway_failure`, `ejections_detected_success_rate`, `ejections_detected_failure_percentage` | counter | upstreams found failing that many times in a row, or outliers of their group by success rate or failure percentage, ejected or not |
| `cluster.<cluster>.outlier_detection.proxy_checks`, `proxy_checks_failed` | counter | MicroProxy's: times the chained proxy was [asked whether it answers](../guides/upstream-resilience.md#settings-and-defaults) after a request failed through it, and those it did not |
| `cluster.<cluster>.outlier_detection.ejections_overflow` | counter | ejections not made because `max_ejection_percent` of the request's routes were ejected already |
| `cluster.<cluster>.outlier_detection.ejections_consecutive_5xx` | counter | Envoy's deprecated count of `consecutive_5xx` detections |
| `cluster.<cluster>.upstream_rq_per_try_timeout` | counter | attempts whose response head did not come within the retry policy's per-try timeout |
| `cluster.<cluster>.ssl.handshake`, `ssl.connection_error` | counter | TLS handshakes with servers and TLS chained proxies that succeeded / failed, or were cut short by `max_stream_duration` |
| `cluster.<cluster>.ssl.retry_without_sni` | counter | TLS handshakes with servers tried again without SNI after the server's `unrecognized_name` alert ([`--tls-retry-without-sni`](../guides/mitm.md#server-tls-failures)) |
| `cluster.<cluster>.upstream_cx_rx_bytes_total`, `_tx_bytes_total` | counter | bytes read from / written to the cluster (decrypted over TLS, as the downstream ones; tunnels included; over QUIC, the datagrams' bytes, added when the connection closes) |
| `cluster.<cluster>.failover` | counter | connection attempts through the cluster that failed and moved on to the route's next choice |
| `cluster.<cluster>.backoff_engaged` | counter | waits ([retries and backoff](../guides/chained-proxies.md#retries-and-backoff)) before trying the cluster after earlier choices failed |
| `cluster.<cluster>.backoff_active` | gauge | requests waiting to try the cluster now: a lighter kind of outlier detection |
| `cluster.<cluster>.health_check.attempt`, `.success`, `.failure` | counter | [health checks](../guides/reverse-proxy.md#check-that-servers-are-up) made, passed, failed |
| `cluster.<cluster>.health_check.network_failure` | counter | health checks without a connection or an answer in time |
| `cluster.<cluster>.health_check.skipped` | counter | health checks that were not made |
| `chained_proxy.<host_port>.health_check.attempt`, `.success`, `.failure`, `.skipped` | counter | the same of a [checked chained proxy](../guides/chained-proxies.md#health-checks) (`microproxy_chained_proxy`) |
| `chained_proxy.<host_port>.health_check.healthy` | gauge | whether that proxy is healthy: 1 or 0 |
| `cluster.<cluster>.health_check.healthy` | gauge | healthy servers now |
| `cluster.<cluster>.membership_total`, `membership_healthy` | gauge | the cluster's servers, and the healthy ones |
| `cluster.<cluster>.update_attempt`, `update_success`, `update_failure` | counter | [DNS lookups](../guides/reverse-proxy.md#find-servers-by-dns) of the cluster's names: made, answered, failed |
| `cluster.<cluster>.update_no_rebuild` | counter | lookups that changed nothing |
| `cluster.<cluster>.ring_hash_lb.size` | gauge | points on the ring of a cluster [balanced by hash](../guides/reverse-proxy.md#balancing-by-hash) |
| `cluster.<cluster>.ring_hash_lb.min_hashes_per_host`, `.max_hashes_per_host` | gauge | the fewest and the most points a server has on it |
| `cluster.<cluster>.maglev_lb.min_entries_per_host`, `.max_entries_per_host` | gauge | the fewest and the most entries a server has in a Maglev table |
| `cluster.<cluster>.lb_hash_random` | counter | requests balanced by hash that had no value to hash, and went to any server |
| `cluster.<cluster>.lb_hash_walked` | counter | requests balanced by hash that went to another server than their own |
| `proxy_proto.v1.found`, `v2.found` / `v1.error`, `v2.error` | counter | [PROXY protocol](../guides/forward-proxy.md#proxy-protocol) headers read / malformed, or not complete in time |
| `proxy_proto.not_found_allowed`, `not_found_disallowed` | counter | connections without a PROXY header: served (optional mode) / closed (required mode, or a signature begun and not finished) |
| `proxy_proto.untrusted_source` | counter | MicroProxy's: connections closed because a PROXY header (or, when one is required, the connection) came from a peer outside `--proxy-protocol-trusted-sources` |
| `tls_inspector.tls_found`, `tls_not_found`, `sni_found`, `sni_not_found`, `alpn_found`, `alpn_not_found`, `client_hello_too_large` | counter | the ClientHellos the proxy reads to decide on a session (transparent TLS, interception) |
| `cache.hits`, `misses`, `stores`, `revalidations`, `stale_served` | counter | the [HTTP cache](../guides/caching.md)'s counts (`HttpCache.stats()`) |
| `concurrency_limit.in_use`, `waiting` / `acquired`, `rq_blocked`, `reclaimed` | gauge / counter | the [concurrency limiter](../guides/concurrency-limiting.md) among the filters; a second limiter's under `concurrency_limit_2`, and so on |
| `http_local_rate_limit.enabled`, `ok`, `rate_limited`, `enforced` | counter | the [local rate limiter](../guides/rate-limiting.md) among the filters: requests it decided on, that had a token, that had none (refused or, in shadow mode, let through), and that it refused; a second limiter's under `http_local_rate_limit_2`, and so on |
| `fault.delays_injected`, `aborts_injected`, `faults_overflow` / `active_faults` | counter / gauge | the [fault filter](../guides/fault-injection.md) among the filters, under Envoy's names: requests delayed (`DI`), aborted (`FI`), and not given a fault because `maxActiveFaults` were active / faults active now; a second filter's under `fault_2`, and so on |
| `compressor.<coding>.compressed`, `not_compressed`, `total_uncompressed_bytes`, `total_compressed_bytes` | counter | the [response compressor](../guides/compression.md) among the filters, per coding (`br`, `gzip`, `deflate`): responses compressed, responses left uncompressed although the client preferred the coding, and the compressed bodies' bytes before and after; a second compressor's under `compressor_2`, and so on |
| `compressor.no_accept_header`, `content_length_too_small` | counter | responses with a body, long enough to compress, to requests without `Accept-Encoding`; responses whose `Content-Length` is below the minimum, whatever the client accepts (Envoy's rules) |
| `request_decompressor.decompressed`, `not_decompressed`, `malformed`, `too_large`, `total_compressed_bytes`, `total_uncompressed_bytes` | counter | MicroProxy's: [request decompression](../guides/request-decompression.md): request bodies decompressed, whole or in part; compressed ones left as they were; those answered `400` because they are not valid for their coding, and `413` because they are over a limit; bytes before and after |
| `mirror.sent`, `dropped`, `failed` / `active` | counter / gauge | MicroProxy's: the [request mirror](../guides/mirroring.md) among the filters: copies sent in full (their response head arrived); abandoned (buffer full, too many in flight, or the request body not read in full: the client left, or the request was answered before its body was read); refused, broken off or unanswered in time by the mirror / copies in flight |
| `ext_authz.ok`, `denied`, `error`, `failure_mode_allowed`, `cache_hits`, `disabled_by_route` | counter | the [external authorization](../guides/external-authorization.md) filter: requests the service allowed / denied (cached answers included), checks that failed (timeout, unreachable, `5xx`, a `grpc-status` other than 0), failed checks let through by failure mode allow, requests answered from its cache, and requests left unchecked because their [per-route config](../guides/scripting.md#per-route-filter-config) turned the check off; a second filter's under `ext_authz_2` |
| `<prefix>.*` | any | MicroProxy's: the stats of any filter source that implements `org.microproxy.stats.StatsSource`, under its `statsPrefix()` (`<prefix>_2`, `<prefix>_3`, ... for later sources with the same prefix, in the order the filters run: the first of those names no earlier source has); a proxy with metrics does not start when a prefix is not letters, digits and `_` in parts separated by dots, or starts with one of the families above (`server`, `http`, `cluster`, `cache`, ...) |
| `connection_pool.total_connections`, `active_connections`, `idle_connections` / `borrow`, `return`, `eviction`, `validation_failure` | gauge / counter | the [shared pool](../guides/forward-proxy.md#shared-server-connection-pool) (`getServerConnectionPoolMetrics()`) |
| `dns.query_attempt`, `query_success`, `query_failure`, `query_timeout` | counter | [lookups of names](../security.md#name-lookups) for requests: begun, answered, failed, without an answer in time. Requests for one name share a lookup |
| `dns.query_active`, `query_pending` | gauge | lookups that run (after their requests gave up, too), and that wait for others to end |
| `dns.rq_pending_overflow` | counter | requests refused as too many lookups were in progress (`503`, `UO`) |
| `server.uptime`, `live`, `concurrency`, `memory_allocated`, `memory_heap_size`, `total_connections` | gauge | seconds running, 1 while `LIVE` (0 once draining or stopping), processors, heap used and committed (`MemoryMXBean`), client connections open |
| `server.state` | gauge | Envoy's numbers: 0 live, 1 draining, 2 pre-initializing, 3 initializing (4 stopped) |
| `server.days_until_first_cert_expiring` | gauge | whole days until the first certificate of the TLS listener expires, its issuers in the file included; 0 once one has. Only with certificates from files or a key store. Not counted: `--listener-client-ca` and the certificates of `--mitm` |
| `http.<name>.downstream_cx_drain_close` | counter | client connections told to go away while draining or with a failed health check, or as a [reload](../guides/reloading.md) made a trusted proxy a client like others that holds more than its share (`Connection: close`, GOAWAY) |
| `http.<name>.held_body_bytes` / `held_body_overflow` | gauge / counter | MicroProxy's: bytes of [bodies held whole](../security.md#bodies-held-whole) now / bodies that found no room |
| `http.<name>.downstream_rq_memory_overflow` | counter | MicroProxy's: HTTP/2 and HTTP/3 requests refused unprocessed because the [memory for client connections](../security.md#client-connection-limits), or their client's share, was in use |
| `http.<name>.downstream_rq_server_connection_overflow` | counter | MicroProxy's: requests answered `503` (`UO`) because their client, or all clients, had as many [connections to servers](../security.md#client-connection-limits) as there is room for |
| `http.<name>.downstream_rq_overload_close` | counter | requests the [overload manager](../guides/overload-manager.md#actions-in-the-data-path)'s `stop_accepting_requests` answered `503` (`OM`, details `overload`) |
| `http.<name>.downstream_cx_overload_disable_keepalive` | counter | client connections the overload manager's `disable_http_keepalive` closed after a request (`Connection: close`, GOAWAY); a connection counts once, under what first told it to go away |
| `listener_manager.total_listeners_active`, `total_listeners_draining` / `listener_stopped` | gauge / counter | listeners accepting, those accepting while the proxy drains / listeners closed |
| `overload.<monitor>.pressure` / `failed_updates` | gauge / counter | the [overload manager](../guides/overload-manager.md)'s monitors (`envoy.resource_monitors.fixed_heap`, `envoy.resource_monitors.global_downstream_max_connections`, `microproxy.resource_monitors.active_requests`, your own): pressure as a rounded percentage (100 = the monitor's maximum, more past it) / measurements that threw |
| `overload.<action>.active`, `scale_percent` | gauge | each configured overload action (`envoy.overload_actions.reduce_timeouts`, ...): 1 while saturated, else 0; its scale as a percentage, 0 to 99 while scaling, 100 saturated |

## HTTP/2 and HTTP/3 codecs

`http2.<direction>.*` and `http3.<direction>.*`, where the
direction is `downstream` (connections from clients) or `upstream` (to servers), Prometheus's
`microproxy_direction`. The names are Envoy's codec stats where Envoy has them; the floods are the
hardening limits of [`Http2Options`](../guides/http2.md) and [`Http3Options`](../guides/http3.md) being hit,
each of which ends the connection.

| stat | type | meaning |
|---|---|---|
| `http2.<dir>.rx_reset`, `tx_reset` | counter | RST_STREAM received / sent |
| `http2.<dir>.goaway_sent`, `goaway_received` | counter | GOAWAY sent / received |
| `http2.<dir>.streams_active` | gauge | streams open |
| `http2.<dir>.header_overflow` | counter | header lists over SETTINGS_MAX_HEADER_LIST_SIZE (the stream is reset) |
| `http2.<dir>.headers_cb_no_stream` | counter | HEADERS for a stream already closed |
| `http2.<dir>.inbound_empty_frames_flood`, `inbound_priority_frames_flood`, `inbound_window_update_frames_flood` | counter | connections closed for too many empty DATA frames or trailers, PRIORITY and RST_STREAM frames, WINDOW_UPDATE frames |
| `http2.<dir>.outbound_control_flood` | counter | connections closed for too many PINGs or SETTINGS, each of which needs an answer, or for leaving 1000 answers unread |
| `http2.<dir>.inbound_rapid_reset_flood` | counter | MicroProxy's: connections closed for too many streams reset (or refused) before their response (Rapid Reset) |
| `http2.<dir>.settings_timeout` | counter | MicroProxy's: connections closed because the proxy's SETTINGS went unacknowledged |
| `http2.<dir>.rx_messaging_error` | counter | malformed frames, header blocks or messages received |
| `http2.<dir>.trailers` | counter | trailers received |
| `http2.<dir>.tx_flush_timeout` | counter | connections closed because writes made no progress for the idle timeout (a peer that stopped reading) |
| `http2.<dir>.stream_flow_control_blocked`, `connection_flow_control_blocked` | counter | MicroProxy's: times DATA waited for a stream's, or the connection's, send window |
| `http2.upstream.coalesced_streams` | counter | MicroProxy's: streams opened on a connection made for another server name ([connection coalescing](../guides/http2.md#connection-coalescing)) |
| `http2.upstream.misdirected_421_retry` | counter | MicroProxy's: requests a coalesced connection answered `421 Misdirected Request`, sent again on a connection of their own |
| `http3.<dir>.rx_reset`, `tx_reset` | counter | request streams the peer reset, or a client stopped (`STOP_SENDING`) before the response ended / the proxy reset |
| `http3.<dir>.goaway_sent`, `goaway_received`, `streams_active` | counter, gauge | GOAWAY, and request streams open |
| `http3.<dir>.qpack_blocked_streams`, `qpack_decoder_errors` | counter | field sections that waited for the QPACK encoder stream / that QPACK could not decode |
| `http3.<dir>.unknown_frames`, `unknown_stream_types` | counter | frames of unknown types (and empty DATA) / unidirectional streams of unknown types received |
| `http3.downstream.early_data_requests`, `too_early_425` | counter | requests that arrived in 0-RTT data / that were answered `425 Too Early` |
| `http3.upstream.tcp_fallback` | counter | requests to a server known to speak HTTP/3 that went over TCP (its QUIC handshake failed, now or recently, it took no new streams, or it gave none in time) |
| `http3.alt_svc_origins` | gauge | origins remembered as offering HTTP/3 in `Alt-Svc` |

## QUIC

`quic.<scope>.*` counts the proxy's QUIC connections by scope (`microproxy_quic_scope`):
`downstream` (the HTTP/3 listener's), `transparent` (those the transparent QUIC listener
intercepts), `masque` (QUIC intercepted inside CONNECT-UDP flows) and `upstream` (the proxy's own,
to HTTP/3 servers and to the servers of QUIC intercepted stream by stream). A connection counts
its packets in plain fields of its own (`QuicConnection.stats()`, see the
[quic module](https://github.com/mahmoudimus/MicroProxy/blob/main/quic/README.md)); they are added to these counters once, when it closes.

| stat | type | meaning |
|---|---|---|
| `quic.<scope>.connections_active`, `connections_total` | gauge, counter | connections open / started |
| `quic.<scope>.handshake_failures.<error>` | counter | connections that ended before their handshake, by error (`microproxy_quic_error`): `timed_out`, `crypto_error` (TLS alerts), `connection_refused`, `protocol_violation`, `transport_error`, `peer_closed`, `application_closed`, `local_close`, `stateless_reset`, `version_mismatch` |
| `quic.<scope>.handshake_ms` | histogram | from a connection's start to its handshake's end |
| `quic.<scope>.rtt_ms` | histogram | smoothed RTT of connections when they closed |
| `quic.<scope>.packets_sent_total`, `packets_received_total`, `packets_lost_total` | counter | packets, counted at close |
| `quic.<scope>.bytes_sent_total`, `bytes_received_total`, `bytes_lost_total` | counter | UDP payload bytes, counted at close |
| `quic.<scope>.pto_total`, `congestion_events_total`, `key_updates_total` | counter | probe timeouts, congestion events, key updates, counted at close |
| `quic.<scope>.zero_rtt_accepted`, `zero_rtt_rejected` | counter | connections whose 0-RTT data was accepted / rejected |
| `quic.<scope>.migrations`, `nat_rebindings` | counter | moves to a new path, counted at close: the proxy following a client to its new address (a NAT rebinding, a migration, the preferred address; not a return to the old path after a failed validation), or the proxy's own connection switching to a path it probed / of those, the proxy following a client to a new port of the same address |
| `quic.<scope>.path_validations`, `path_validation_failures` | counter | PATH_CHALLENGEs answered / validations that got no PATH_RESPONSE in time: a client's new path the proxy then left for the old one, or a path the proxy probed |
| `quic.<scope>.stray_datagrams` | counter | datagrams from an address a connection takes no packets from, dropped: a client's new address during the handshake, or a server's that is not the one it connected to |
| `quic.<scope>.stateless_reset_received`, `dropped_datagrams` | counter | connections ended by a stateless reset; datagrams dropped because a connection fell behind |
| `quic.<scope>.congestion_controller.<name>` | counter | connections by congestion controller (`microproxy_congestion_controller`: `cubic`, `new_reno`, `bbr`) |
| `quic.<scope>.version_negotiation_sent`, `retry_sent`, `stateless_reset_sent`, `connections_refused` | counter | what the scope's server endpoints answered without a connection |

## Transparent QUIC and CONNECT-UDP

| stat | type | meaning |
|---|---|---|
| `quic_transparent.flows_active`, `pending_initials` | gauge | client flows known / whose ClientHello is being read or decided on |
| `quic_transparent.intercepted_total`, `relayed_total` | counter | flows intercepted (as HTTP/3, or stream by stream) / relayed untouched |
| `quic_transparent.dropped_initials.<reason>` | counter | datagrams of client flows dropped (`microproxy_drop_reason`): `cap` (a bound on pending or relayed flows, or held bytes), `malformed` (no readable ClientHello, too small), `timeout` (still pending), `refused` (no SNI, a `DROP` decision, a server that cannot be reached) |
| `quic_transparent.relay_rx_bytes_total`, `relay_tx_bytes_total` | counter | bytes relayed from clients / from servers, counted when relays end |
| `destination.denied`, `destination.denied.<reason>` | counter | destinations the [destination policy](../security.md#which-servers-clients-can-reach-ssrf) refused, all and by reason (`loopback`, `link_local`, `platform_endpoint`, `private_network`, `shared_address_space`, `benchmarking`, `documentation`, `reserved`, `multicast`, `broadcast`, `unique_local`, `site_local`, `discard`, `unspecified`, `this_network`, `reserved_name`, `own_platform` (the operator's denylist), `connect_port`, `connect_ip_literal` (the `CONNECT` policy), `self_destination`, `userinfo`, `malformed_host`, `non_canonical_address`, `credential_source` (the client address is outside the source blocks of its [credential](../security.md#credential-binding)), `credential_upstream` (the destination is outside its upstream list), and only with [groups](../guides/groups.md) `another_group` (a server or address of another one), `not_listed` (not among the group's `destinations`) and `no_answer` (your own groups did not say whose the address is)); every reason is a counter from startup, so that a rate alert has a series before the first denial; the same lines are logged, as [one decision line each](../security.md#what-is-logged) |
| `destination.allowed_by_operator` | counter | connections to a destination that is denied by default, let through by an `--allow-internal` allowance or a filter's per-exchange `destinationAllowance()` (not the operator-configured upstreams, which need none; each use is logged, at debug level with reason `allowed_by_cidr` or `allowed_by_host`, at INFO with `allowed_by_exchange`) |
| `destination.allowed_by_exchange` | counter | those of them that a filter's per-exchange `destinationAllowance()` let through |
| `auth.failures`, `auth.failures.missing`, `auth.failures.rejected`, `auth.failures.access_denied` | counter | requests that were refused for want of valid proxy credentials, all, those that carried no `Proxy-Authorization` (a browser's first request before its `407` retry is one), those whose credentials the authenticator refused, and, on a relay, those of a user its backend's access rule refused (`403`); a relay's user authentication counts here too, and each is a [decision line](../security.md#what-is-logged) |
| `credential.<name>.rq_total`, `rq_denied`, `rx_bytes`, `tx_bytes` | counter | the exchanges of a [credential](../security.md#credential-binding) the authenticator is configured with (`microproxy_credential`, the user name, made fit for a name), those of them its binding refused, the bytes its clients sent to the proxy and the bytes the proxy sent them, counted when each exchange ends (a tunnel's when it closes). One series each for at most `--stats-max-clusters` credentials (100 by default), whatever clients send |
| `credential.other.rq_total`, `rq_denied`, `rx_bytes`, `tx_bytes` | counter | the same for every other user name an authenticator accepted: one series, so the number of series is bounded by the configuration. Requests that were not authenticated are `auth.failures`, not these |
| `host.mismatch`, `host.mismatch.<where>` | counter | requests in an intercepted session that named another origin than the session's server and were answered `421` ([Host and SNI consistency](../security.md#host-and-sni-consistency)), all and by where: `mitm` (a `CONNECT` session), `transparent_tls` (a connection routed by its SNI), `transparent_quic` (a flow of the transparent QUIC listener), and only with [groups](../guides/groups.md) `group` (a connection of one) |
| `masque.udp_flows_active`, `udp_flows_total` | gauge, counter | CONNECT-UDP flows open / accepted |
| `masque.datagrams_rx`, `datagrams_tx`, `capsules_rx`, `capsules_tx` | counter | UDP payloads from / to clients, and those of them in DATAGRAM capsules (all of them over HTTP/2 and HTTP/1.1), counted when flows end |
| `masque.rx_bytes_total`, `tx_bytes_total` | counter | payload bytes from / to clients, counted when flows end |
| `masque.datagrams_dropped`, `datagrams_dropped.to_target`, `datagrams_dropped.to_client` | counter | datagrams dropped by a flow's full queue, counted when flows end: all of them, then by direction (the two add up to the first): `to_client` (the target's datagrams, a client's flow-control window that stays closed among the causes) and `to_target` (the client's, a sender to the target that does not keep up, such as a slow UDP hook) |
| `masque.flow_rejected.<reason>` | counter | CONNECT-UDP requests refused (`microproxy_reject_reason`): `limit` (too many flows) or `policy` (no direct route, a filter's answer) |
| `masque.quic.*` | | as `quic_transparent.*`, for the QUIC inside CONNECT-UDP flows (`masque.quic.intercepted_total`, ...) |
| `quic.messages_rx`, `messages_tx` | counter | whole messages cut from the streams of QUIC intercepted stream by stream for the message hook (`streamMessage`, `on_quic_message`), and the messages it returned that the proxy framed and sent |
| `quic.framing_errors` | counter | such streams reset because a peer sent a message over the framing's limit, or bytes its framer cannot read |

## SOCKS, tunnels and WebSockets

| stat | type | meaning |
|---|---|---|
| `socks.<version>.connections_total` | counter | SOCKS clients by version (`microproxy_socks_version`: `v4`, `v5`) |
| `socks.auth_failures`, `command_not_supported` | counter | clients refused by authentication / requests for a command other than CONNECT |
| `socks.replies.<reply>` | counter | replies by SOCKS5 code (`microproxy_socks_reply`: `succeeded`, `general_failure`, `not_allowed`, `network_unreachable`, `host_unreachable`, `connection_refused`, `ttl_expired`, `command_not_supported`, `address_type_not_supported`); a SOCKS4 client's by the code it stands for |
| `tunnel.active` | gauge | tunnels open |
| `tunnel.<kind>.total` | counter | tunnels opened by kind (`microproxy_tunnel_kind`): `h1_connect`, `h2_connect`, `h3_connect`, `socks`, `forwarded` (through a chained proxy, or a session's server), `raw` (TLS relayed undecrypted, `tcp://` reverse proxying, other upgrades) |
| `tunnel.rx_bytes_total`, `tx_bytes_total`, `tunnel.duration_ms` | counter, histogram | bytes from / to clients and how long tunnels were open, counted when they close |
| `reverse_tunnel.<backend>.cx_active`, `cx_total` | gauge, counter | [reverse tunnels](../guides/reverse-tunnels.md#observability) open / opened, by backend (`microproxy_tunnel_backend`): on a relay, the agents' tunnels it took over; on an agent, the tunnels it serves |
| `reverse_tunnel.<backend>.rq_active`, `rq_total` | gauge, counter | on a relay: streams open on the backend's tunnels / user requests and `CONNECT`s sent down them (one per stream, so a request sent again after an agent left it unprocessed, or by the [retry policy](../guides/upstream-resilience.md#retry-policy), counts again) |
| `reverse_tunnel.<backend>.no_agent` | counter | on a relay: user requests answered `503` (`UH`) because the backend had no agent connected, or only agents that paused their tunnels while their target is unhealthy; a backend whose agents are all full answers `503` (`UO`) and counts in the cluster's `upstream_cx_pool_overflow` instead |
| `reverse_tunnel.<backend>.affinity_hit`, `affinity_miss` | counter | on a relay that balances the backend by hash: streams of requests with a hash on the agent instance it fell to, or on another because that one had no tunnel with room (see [Affinity](../guides/reverse-tunnels.md#affinity)) |
| `reverse_tunnel.<backend>.cx_overflow` | counter | on a relay: agent upgrades refused `503` because the backend or the agent had as many tunnels as the relay allows (`tunnel_max_tunnels`, `tunnel_max_tunnels_per_agent`) |
| `reverse_tunnel.<backend>.inverting_proxy_polls_active`, `inverting_proxy_rq_waiting` | gauge | on a relay, for a backend of [inverting-proxy agents](../guides/reverse-tunnels.md#agents-of-googleinverting-proxy): their polls open / user requests waiting for one of them |
| `reverse_tunnel.<backend>.inverting_proxy_rq_total`, `inverting_proxy_rq_expired` | counter | on a relay: user requests those agents took / that none took in time (`503`, `UO`) |
| `reverse_tunnel.<backend>.inverting_proxy_answers_refused` | counter | on a relay: answers of those agents refused `404` or `409` |
| `reverse_tunnel.<backend>.reconnects` | counter | on an agent: tunnels opened again after an earlier one of the same connection closed or failed |
| `websocket.sessions_active`, `sessions_total` | gauge, counter | WebSocket sessions open / opened |
| `websocket.frames_rx`, `frames_tx`, `messages_rx`, `messages_tx` | counter | frames read and written, and messages joined for and sent after the message hook, of the sessions whose frames are parsed (those with frame or message hooks) |
| `websocket.deflate_bytes_saved` | counter | bytes permessage-deflate saved on what the proxy compressed again |
| `websocket.unjudged` | counter | WebSocket connections ended or refused because their frames could not be shown to a hook that may change or drop them |
| `websocket.close_codes.<code>` | counter | Close frames by status code, `1000` to `1015` (`1005` when there is none) or `other` (`microproxy_close_code`) |

## Hooks

`hooks.<family>.*` for each family of hooks (`microproxy_hook`): `http_filters` (the
head hooks `clientToProxyRequest`, `proxyToServerRequest`, `serverToProxyResponse` and
`proxyToClientResponse`), `frame_interceptor`, `tcp` (`tcpMessage`), `udp` (`udpMessage`),
`quic_stream` (`streamData`), `quic_message` (`streamMessage`), `quic_datagram` (`datagram`),
`websocket_frame`, `websocket_message`, and `starlark` (every call into a script). The `starlark`
family is kept per script and hook function, as `hooks.starlark.<script>.<hook>.*`, tagged
`microproxy_script` (the file name without `.star`, or `--script-name`) and
`microproxy_script_hook` (`on_request`, `on_response`, `on_frame`, `on_tcp_message`, ...); a
script's stats for a hook are made on its first call.

| stat | type | meaning |
|---|---|---|
| `hooks.<family>.invocations`, `errors` | counter | calls, and calls that failed: they threw, or returned what they may not. What they were to judge [is not passed on](../guides/filters.md#when-a-hook-fails) |
| `hooks.<family>.drops`, `rewrites` | counter | calls that dropped what they were given (returned null or nothing) / replaced it, or answered for the server (not for `starlark`) |
| `hooks.<family>.latency_us` | histogram | microseconds calls took, in buckets of 1, 5, 10, 25, ... 1000000 µs |
| `hooks.starlark.<script>.<hook>.steps` | histogram | interpreter steps each call ran, in buckets of 10, 100, ... up to the step limit |
| `hooks.starlark.<script>.<hook>.alloc_bytes` | histogram | about how many bytes of values each call created (an [estimate](starlark-api.md#script-budgets)), in buckets of 1 KiB, 4 KiB, 16 KiB, ... up to the budget |
| `hooks.starlark.<script>.<hook>.budget_exceeded.<kind>` | counter | calls stopped by a budget: `steps`, `memory` or `time` (`microproxy_budget`) |

The clock is read only with metrics on (a script call also reads it for its deadline and its
exchange's totals). A hook that changes what it was given in place, rather than returning
something else, counts as neither a drop nor a rewrite.

</div>
