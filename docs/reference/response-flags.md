# Response flags

Why an exchange ended as it did: the Envoy response flag and the response code details the proxy
sets for each cause. Use this page to read access logs, metrics
(`downstream_rq_response_flag.<flag>`), traces and `ctx.response_flags` in scripts.

## Response flags and details

`FlowContext.failure()`, `responseFlags()` and `responseCodeDetails()` tell why an exchange ended
as it did; trackers, filters, scripts (`ctx.failure`, `ctx.response_flags`,
`ctx.response_code_details`) and `HttpLogger` lines see them. The proxy sets these flags (the
`ResponseFlag` enum names Envoy's flags, and a filter can add one with `ctx.addResponseFlag`):

| cause | flag | details |
|---|---|---|
| connection refused, unreachable or timed out; a chained proxy refused the `CONNECT` (`ConnectFailed`, whose `reason()` and `chainedProxyStatus()` say how) | `UF` | `proxy_failure:connect_failed` |
| the server's name did not resolve, or not in time (`UnresolvedHost`) | `DF` | `proxy_failure:unresolved_host` |
| TLS with the server or a chained proxy failed (`TlsFailed`) | `UF`, and `%UPSTREAM_TRANSPORT_FAILURE_REASON%` (`TlsFailed.reason()`: `certificate_revoked: ...`) | `proxy_failure:tls_failed` |
| the server did not answer in time (`ServerTimeout`) | `UT` | `proxy_failure:server_timeout` (`upstream_response_timeout` mid-response) |
| a malformed response (`BadServerResponse`), one whose head has more fields than `max_headers_count` included | `UPE` | `proxy_failure:bad_server_response` |
| a response body larger than a filter or [script](starlark-api.md#large-bodies) that must see it whole may hold (`BadServerResponse`, `502`) | `UPE` | `proxy_failure:response_too_large` |
| more than 100 interim (`1xx`) responses to a request (`BadServerResponse`, `502`) | `UPE` | `proxy_failure:too_many_interim_responses` |
| a body without room among those [held whole](../security.md#bodies-held-whole): a response's (`502`), a request's (`413`) | `UPE`, `DPE` | `proxy_failure:held_bodies_full`, `held_bodies_full` |
| the server closed before its response head was complete | `UC` | `proxy_failure:bad_server_response` |
| the server reset or closed mid-response | `UR` | `upstream_reset_after_response_started` |
| nowhere to send it (`NoRoute`) | `NR` | `proxy_failure:no_route` |
| the shared pool was exhausted, an upstream's [circuit breaker](../guides/upstream-resilience.md#circuit-breakers) was open, a relay's agents stayed full, or too many [names were being looked up](../security.md#name-lookups) (`NoConnectionAvailable`) | `UO` | `proxy_failure:no_connection_available` |
| the retry policy would have retried, but the upstream's `max_retries` circuit breaker or the [retry budget](../guides/upstream-resilience.md#retry-budget) had no room: the attempt's answer stands | `UO`, with that answer's flags | as that answer (`via_upstream` for a relayed response) |
| a relay's backend had no tunnel agent connected (`NoTunnelAgent`, `503`) | `UH` | `proxy_failure:no_tunnel_agent` |
| [outlier detection](../guides/upstream-resilience.md#outlier-detection) has ejected every route of the request, such as the server it goes straight to (`NoHealthyUpstream`) | `UH` | `proxy_failure:no_healthy_upstream` |
| a relay's route named a backend it does not know (`UnknownBackend`, `404`) | `NR` | `proxy_failure:unknown_backend` |
| the destination policy refused the destination (`DestinationDenied`, `403`) | `NR` | `proxy_failure:destination_denied` |
| a request for the tunnel path of a relay that takes agents on its user listener, which is no agent's upgrade (`404`) | `NR` | `tunnel_path` |
| an agent's tunnel `CONNECT` named another host or a TCP port the agent does not list (`403`, see [TCP](../guides/reverse-tunnels.md#tcp)) | none | `tunnel_tcp_refused` |
| a refused or malformed request (`BadRequest`), or one too large (`RequestTooLarge`); also a [compressed body](../guides/request-decompression.md) that is malformed or becomes too large | `DPE` | `proxy_failure:bad_request`, `proxy_failure:request_too_large`, `downstream_protocol_error` |
| a request head over `max_headers_count` (`431`) | `DPE` | `http1.too_many_headers`, `http2.too_many_headers`, `http3.too_many_headers` |
| a request head over its size limit, `max_request_headers_kb` or the protocol's own (`431`) | `DPE` | `http1.headers_too_large`, `http2.headers_too_large`, `http3.headers_too_large` |
| a request header (or trailer) name with an underscore, refused (`400`) by `headers_with_underscores_action` `reject_request` | `DPE` | `unexpected_underscore` |
| a [request target](../guides/forward-proxy.md#request-targets) that is no path, `http`, `https`, `ws` or `wss` URI or `OPTIONS *`, or has a `#`, or a `CONNECT`'s without a valid port, or one (or a `Host`) whose host is percent-encoded or not ASCII or whose port is not valid, refused (`400`) | `DPE` | `invalid_request_target` |
| an HTTP/1 request with more than one `Host` field, or one holding a list (`h, h`), equal values included (RFC 9112 section 3.2), refused (`400`) before any other answer (overload, path normalization, a tunnel listener's `404` or `405`). (HTTP/2 and HTTP/3 requests with two `host` fields are malformed: a stream error.) Any comma in `Host` is refused, though the URI grammar allows one in a host name | `DPE` | `invalid_host_header` |
| the client left before the response was complete, and the proxy had read that before it closed anything itself. An HTTP/3 connection that ends by its idle timeout counts too, as the client has to keep it alive. An HTTP/1 client that ends its output while its request waits for the server, or for more of the response, counts as gone after a second or two, unless the proxy [keeps half-closed clients](properties.md) (`half_closed_clients`) | `DC` | `downstream_remote_disconnect` |
| the proxy ended the client's connection or stream before the response was complete, as when it stops or finds an error in the client's HTTP/2, HTTP/3 or QUIC. If the client leaves at the same moment, what the proxy knew of first is recorded | `DC` | `downstream_local_disconnect` |
| the settings changed while it was in progress ([reload](../guides/reloading.md)), and do not allow it any more: its login is gone or its destination is denied | `DC` | `settings_changed` |
| a reload took away its server, which then did not take it or was to be asked again, and changed more than servers, so that it goes to no other (`503`) | none | `settings_changed` |
| the client of an intercepted `CONNECT` did not complete the TLS handshake with the proxy: it rejected the certificate or left (`TlsFailed`; the status stays the `200` sent, and a failure of the server's before it stays the failure) / stopped until the handshake timeout or the idle timeout | `DC` / `SI` | `downstream_tls_failed` |
| the client reset its HTTP/2 or HTTP/3 stream, or stopped an HTTP/3 one (`STOP_SENDING`) before the response ended | `DR` | `downstream_remote_reset` |
| a `ConcurrencyLimiter` refused it | `RL` | `concurrency_limited` |
| a `LocalRateLimiter` refused it (not in shadow mode) | `RL` | `local_rate_limited` |
| a [`FaultInjection`](../guides/fault-injection.md) filter delayed it (`--fault-delay`) | `DI` | as the rest of the exchange (`via_upstream`, ...) |
| a `FaultInjection` filter answered it itself (`--fault-abort`), or a script that called `ctx.add_response_flag("FI")` | `FI` | `fault_filter_abort` (a script's answer: `filter`) |
| every chained proxy (with backoff between them) failed; or the [retry policy](../guides/upstream-resilience.md#retry-policy) would have retried the last attempt, but `num_retries` were used up | `URX`, with the last one's flag | as the last failure (`via_upstream` for a relayed response) |
| an exchange, tunnel or CONNECT-UDP flow sat idle for the idle timeout, or an HTTP/2 or HTTP/3 request body for `stream_idle_timeout` (`408` before the response) | `SI` | `stream_idle_timeout` |
| an exchange, tunnel or flow still in progress when its client connection's `drain_timeout` was up after its `max_connection_duration` or `max_requests_per_connection` ([connection lifetime](../guides/protocol-policies.md#connection-lifetime)) | `DT` | `max_connection_duration_reached`, `max_requests_per_connection_reached` |
| the whole request did not arrive within `request_timeout` (`408` before the response) | none (`LR` if the response had started) | `request_overall_timeout` |
| the exchange took longer than `max_stream_duration`, or a `CONNECT` or an upgrade was not answered within it (`408` before the response; the stream reset or the HTTP/1 connection closed after) | `DT` | `max_duration_timeout` |
| the proxy authenticator refused the client (`407`) | `UAEX` | `auth_rejected` |
| an [external authorization](../guides/external-authorization.md) service refused the request (its answer) / did not answer in time, failed or answered `5xx` or a `grpc-status` other than 0 (`403`) | `UAEX` (none with failure mode allow) | `ext_authz_denied` / `ext_authz_error` |
| the [external authorization](../guides/external-authorization.md) check cannot carry the client's request (a control character in a header sent to the service) (`400`) | `DPE` | `ext_authz_invalid_request` |
| the [overload manager](../guides/overload-manager.md)'s `stop_accepting_requests` refused it (`503`) | `OM` | `overload` |
| a filter aborted the exchange (returned `null`) | `LR` | `filter_aborted` |
| a hook that was to judge the traffic [failed](../guides/filters.md#when-a-hook-fails), and what carried it was ended | `LR` | `websocket_message_hook_failed`, `websocket_frame_hook_failed`, `tcp_hook_failed`, `udp_hook_failed`, `quic_hook_failed`, `http2_frame_hook_failed`, `http3_frame_hook_failed`, `interception_hook_failed` |
| a WebSocket frame that no hook could be shown, as RFC 6455 forbids it | `LR` | `websocket_hook_failed` |
| `425 Too Early` for a request in 0-RTT data | none | `too_early` |
| [path normalization](../guides/reverse-proxy.md#path-normalization) refused the request (`400`) or redirected it (`307`) | none | `path_normalization_failed` |
| the [token](../guides/jwt.md) its route asks for is missing or does not count (`401`, `403` for another audience, `400` for more than one) | none | `jwt_authn_access_denied{<reason>}` |
| a rewrite, or a filter, makes it a request of a route that asks for [other tokens](../guides/jwt.md) (`403`) | none | `jwt_other_rule` |
| its client address sent too many forged [tokens](../guides/jwt.md#forged-tokens-cost-time) (`429`) | `RL` | `jwt_authn_access_denied{Too_many_invalid_Jwts}` |
| a reverse proxy's route [answered it](../guides/reverse-proxy.md#answer-without-a-server), with a redirect or a fixed response | none | `direct_response` |
| a route's redirect led back to the same URL (`508`) | none | `redirect_loop` |
| served from the cache, or by a filter's short-circuit, or from a replay | none | `cache`, `filter`, `replay` |
| the server's response, relayed | none | `via_upstream` |
| a transparent QUIC flow | none (`UAEX` when the authenticator refused it) | `quic_relayed`, `quic_dropped`, `quic_streams` |

The `ConcurrencyLimiter` answers `429` by default, as a rate limit does, so it sets `RL` rather
than `UO` (Envoy's circuit-breaker overflow, which this proxy keeps for its circuit breakers and its
exhausted pool). A `425 Too Early` has no flag: Envoy has none for it, and a custom one would be
meaningless to its tools; `too_early` in the details tells it apart. A response from the cache gets no `RFCF` either,
since the cache is no filter of Envoy's: `cache` in the details and `%MP_RESPONSE_SOURCE%` say it.
