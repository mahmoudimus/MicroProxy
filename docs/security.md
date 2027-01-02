# Security

What to do before others use your proxy, what is safe by default, and how to change each default. Do the steps for your kind of
proxy first. The rest of the page is for looking things up.

## Before you let others in

| Your proxy | Steps |
|---|---|
| stands in front of your servers | [A reverse proxy](#a-reverse-proxy) |
| takes your clients to other people's servers | [A forward proxy](#a-forward-proxy) |
| takes users to services behind a firewall, over a tunnel | [A reverse proxy](#a-reverse-proxy), and say [who may open which backend](guides/reverse-tunnels.md#per-backend-user-access) |

### A reverse proxy

```bash
java -jar microproxy.jar --port 443 --server --listener-cert fullchain.pem --listener-key privkey.pem \
    --reverse http://127.0.0.1:9000 --modify-headers '|Remote-User|' \
    --request-timeout 60000 --local-rate-limit 100/1s --admin-port 9901
```

1. **Let others connect, over TLS.** Without `--server` only this machine can. `--listener-cert` and `--listener-key` take the
   files that your certificate tool writes.
2. **Remove the headers your server takes for a login,** such as `Remote-User`. The proxy removes what a client claims in
   `X-Forwarded-For` and its like, and says the client's address itself. It
   [cannot know the others](#what-your-servers-are-told).
3. **Say who is in front.** Behind a load balancer, name it with `--trusted-proxies` or `--proxy-protocol-trusted-sources`. Else
   all clients have [its address](#who-the-client-is), and share one limit. Name a proxy in `--trusted-proxies` only if it writes or
   removes every `X-Forwarded-*` header itself. [How to in nginx and HAProxy](#a-proxy-in-front).
4. **Limit time and number of requests.** Neither has a default. `--request-timeout` ends a request that takes longer to arrive;
   leave room for your largest uploads. `--local-rate-limit` counts [for each client](guides/rate-limiting.md).
5. **Limit the size of uploads in your server.** The proxy has no limit for a body that only passes through it.
6. **Keep the admin API private.** It can stop the proxy. Leave it on loopback, or give it a token with
   `--admin-token-file`. The statistics (`--stats-port`) have no token at all.
7. **Decide what you record.** Body logs, HAR and WARC files hold [everything, secrets included](#sensitive-data).
8. **Look for warnings.** `curl -s localhost:9901/config_dump` lists each setting that
   [weakens a protection](#settings-that-weaken-a-protection) under `security_warnings`. It should be empty.

<a id="a-proxy-in-front"></a>

What a proxy in front of this one must do, so that no client's `X-Forwarded-Host`, `X-Forwarded-Prefix` or `X-Forwarded-User`
gets through:

```nginx
proxy_set_header X-Forwarded-For    $remote_addr;
proxy_set_header X-Forwarded-Proto  $scheme;
proxy_set_header X-Forwarded-Host   $host;
proxy_set_header X-Forwarded-Prefix "";       # removes it; the same for each other one your server reads
proxy_set_header X-Forwarded-User   "";
```

```haproxy
http-request del-header x-forwarded- -m beg
http-request set-header X-Forwarded-For %[src]
http-request set-header X-Forwarded-Proto https if { ssl_fc }
http-request set-header X-Forwarded-Proto http  if !{ ssl_fc }
```

You need not limit connections: [that has a default](#client-connection-limits). Nor clean up paths: `/a/../admin` is `/admin`
[to your routes, your filters and your server](#paths-that-hide-from-your-rules).

### A forward proxy

```bash
java -jar microproxy.jar --port 8443 --server --listener-cert fullchain.pem --listener-key privkey.pem \
    --proxy-auth-file users.txt \
    --deny-destination auth.example.com --deny-destination '*.api.example.com' --admin-port 9901
```

1. **Ask for a password.** Add `--proxy-auth-file` or [your own check](guides/authentication.md), a firewall, or both.
   Without a login the launcher [does not start](#exposure-who-can-use-the-proxy) a forward proxy for other machines.
2. **Encrypt the way to the proxy.** Basic passwords cross a plain listener in clear text. Use a
   [TLS listener](guides/forward-proxy.md#tls-listener) on a network you do not trust.
3. **Block internal ranges at the network too.** The proxy refuses them by itself, but it should not be the
   [only layer](#deploying-a-proxy-others-can-use).
4. **List your own hosts** with `--deny-destination`: your login server, your internal APIs, and
   [internal services on public addresses](#keep-clients-away-from-your-own-hosts).
5. **Say who shares an address.** If many people come from one, such as an office's, name it with
   [`--shared-client-addresses`](#client-connection-limits). Else they share one client's connections.
6. **Say who is in front.** Behind a load balancer, name it with `--trusted-proxies` or
   `--proxy-protocol-trusted-sources`, so that [the client's address](#who-the-client-is) is right.
7. **Decide by the normalized path** if your filters or scripts allow or refuse by path. A forward proxy leaves paths as they
   are sent, and on those [a client can get around the rule](#paths-that-hide-from-your-rules).
8. **Guard the interception CA** if you use `--mitm`: set `--mitm-ca-password-file` and keep the key file private.
   [Every client that trusts it](#trust-settings) accepts what it signs.
9. **Keep the admin API private,** as above.
10. **Decide what you record,** as above. With `--mitm` that has the contents of HTTPS.
11. **Look for warnings,** as above.

## What is safe by default

Most flags have a properties key of the same name ([Command-line flags](reference/cli.md)).

<div class="mp-explorer-source" markdown data-search="Search defaults, such as TRACE or port">

### Who can connect, and where to

| By default | Change it with | More |
|---|---|---|
| Nobody can use a forward proxy from another machine without a login: it does not start. | `--allow-open-proxy` | [Who can use the proxy](#exposure-who-can-use-the-proxy) |
| Only this machine can connect. | `--server` (`allow_local_only=false`) | [Who can use the proxy](#exposure-who-can-use-the-proxy) |
| Clients are asked for no TLS certificate. | `--listener-client-ca <file>` | [Client certificates](guides/forward-proxy.md#client-certificates) |
| Certificate files that every user of the machine may write are refused. | cannot be turned off | [Renewed certificates](guides/forward-proxy.md#renewed-certificates) |
| Loopback, private networks and instance metadata are off limits. | `--allow-internal <cidr or host>` | [Reachable servers](#which-servers-clients-can-reach-ssrf) |
| `CONNECT` reaches port 443 only. | `--connect-port`, `--connect-any-port` | [`CONNECT`](#which-connects-are-accepted) |
| `CONNECT` to an IP address is refused. | `--connect-ip-literals` | [`CONNECT`](#which-connects-are-accepted) |
| CONNECT-UDP reaches port 443 only. | `--connect-udp-port`, `--connect-udp-any-port` | [`CONNECT`](#which-connects-are-accepted) |
| A request for another site inside an opened HTTPS session gets `421`. | cannot be turned off | [Host and SNI](#host-and-sni-consistency) |
| The proxy follows no redirects itself. | cannot be turned off | [Redirects](#redirects) |
| Headers that name the client are not believed. | `--trusted-proxies`, `--proxy-protocol-trusted-sources` | [Who the client is](#who-the-client-is) |
| The admin API is off. On, it listens on `127.0.0.1`, and needs a token anywhere else. | `--admin-address`, `--admin-insecure` | [Admin security](observability/admin.md#security) |
| So are the statistics. On, they listen on `127.0.0.1`. | `--stats-address` | [Metrics](observability/metrics.md) |

### What requests may look like

| By default | Change it with | More |
|---|---|---|
| Requests that two servers could read differently get `400`. | `--allow-chunked-length` accepts one kind | [Request smuggling](#request-smuggling) |
| A request may have 100 header fields. | `--max-headers-count` | [Header limits](guides/protocol-policies.md#header-limits) |
| An HTTP/1 head must arrive within 30 seconds. | `--request-head-timeout` | [Denial of service](#denial-of-service) |
| `TRACE` gets `405`. | `--allow-trace` | [`TRACE`](#loops-trace-and-max-forwards) |
| A request that comes back to the proxy gets `508`. | `--proxy-alias` sets the name it looks for | [Loops](#loops-trace-and-max-forwards) |
| Traffic whose filter or script fails is not passed on. | `--hook-failure-mode-allow` | [When a hook fails](guides/filters.md#when-a-hook-fails) |
| A reverse proxy has one spelling for a path, and refuses `%2F` in it. | `--no-normalize-path`, `--no-merge-slashes`, `--path-with-escaped-slashes` | [Paths](#paths-that-hide-from-your-rules) |
| A reverse proxy drops headers with `_` in the name. | `--headers-with-underscores` | [Underscores](#header-names-with-underscores) |
| With a provider of [tokens](guides/jwt.md), every route to a server says which it needs, or the proxy does not start. | `jwt:none` on the route | [JSON Web Tokens](guides/jwt.md) |
| With [groups](guides/groups.md), the proxy does not start with a setting that is not known to keep them apart. A server name that is nobody's is refused before a certificate is shown. A group's users reach only what its list has, and no server of another group. | nothing | [Groups](guides/groups.md) |
| A reverse proxy tells servers the client's address itself. What a client says of itself stops there. | `--forwarded-headers` | [What servers are told](#what-your-servers-are-told) |
| Clients cannot strip protected headers with `Connection`. | `--protected-headers` adds more | [Protected headers](#connection-tokens-and-protected-headers) |

### What the proxy trusts and writes down

| By default | Change it with | More |
|---|---|---|
| Servers' certificates are checked. | `--mitm-trust-all`, for tests only | [Trust settings](#trust-settings) |
| So is a chained proxy's, before it gets a login or a request: it has to be for the host you name. | in Java, `ChainedProxy.verifiesHostName()` | [Its name](guides/chained-proxies.md#a-proxy-whose-certificate-is-for-another-name) |
| Only TLS 1.3 and 1.2 are spoken. | `--tls-protocols` | [TLS versions](guides/mitm.md#tls-protocol-versions) |
| HTTP/3 early data, which can be replayed, is refused. | `--http3-0rtt` | [0-RTT](guides/http3.md#0-rtt-to-the-proxy) |
| `Proxy-Authorization` is never forwarded. | cannot be turned off | [Authentication](guides/authentication.md) |
| Logs name the parameters of a URL's query, without their values. | `--log-query-values` | [Sensitive data](#sensitive-data) |
| Header logs hide `Authorization` and cookies. Bodies are not hidden. | [the logger's settings](observability/request-logging.md) | [Sensitive data](#sensitive-data) |

</div>

### What is off by default

You have to turn these on:

| Protection | Turn it on with | Without it |
|---|---|---|
| Authentication | `--proxy-auth-file` | anyone on this machine can use the proxy; from Java, anyone who can connect |
| Rate limit | [`--local-rate-limit`](guides/rate-limiting.md) | one client can send any number of requests |
| Limit of running requests | [`--max-concurrent-per-client`](guides/concurrency-limiting.md) | one client can have any number of them in progress |
| Time for a request to arrive | [`--request-timeout`](guides/protocol-policies.md#request-and-stream-timeouts) | a client that sends its body slowly, but steadily, holds a connection to your server |
| Time for a whole exchange | [`--max-stream-duration`](guides/protocol-policies.md#max_stream_duration) | so does a client that reads the answer slowly |
| Size of a body that passes through | your server, or a [filter](guides/rewriting-bodies.md) that reads it whole | a client can send any amount |
| DNS validation | [`--dnssec`](guides/dnssec.md) | forged DNS answers are believed |

### Settings that weaken a protection

Some options take a protection away, for a test or an old client. A proxy that starts with one logs a line that says what it
allows an attacker, and which option restores the protection:

```text
WARNING: MicroProxy security warning setting=allow_trace allows: a server that answers TRACE repeats the request, its
cookies and passwords included, to whoever can make a client send one. To restore the protection: leave out --allow-trace
```

`curl -s localhost:9901/config_dump` lists them all under `security_warnings`. An empty list is what you want for a proxy
that others use.

<details markdown>
<summary>Which settings are warned of</summary>

| Setting | Flag |
|---|---|
| **Who can use the proxy** | |
| `allow_open_proxy`: a forward proxy beyond loopback without a login, from Java too | `--allow-open-proxy` |
| a login or admin token on a listener without TLS that is not on loopback (`proxy_auth_file`, `tunnel_user_auth`, `admin_token`) | `--proxy-auth-file`, `--tunnel-user-auth`, `--admin-token-file` |
| `listener_client_ca` with a public CA; `withAuthenticateSslClients` with an `SSLContext` that trusts every certificate | `--listener-client-ca` |
| `tunnel_user_auth`: a relay with neither a user login nor access rules | `--tunnel-user-auth`, `--tunnel-backend-access` |
| `ext_authz_failure_mode_allow` | `--ext-authz-failure-mode-allow` |
| `hook_failure_mode_allow` | `--hook-failure-mode-allow` |
| a [provider of tokens](guides/jwt.md) with `audiences:*`, `require_expiration:false`, `clock_skew_seconds` over 300, or keys that count for more than a week (`cache_duration_ms` and `max_stale_ms` together) | `--jwt-provider` |
| `jwt_client_chooses:true` on a route where a client can choose | `--reverse-route` |
| `jwt_bypass_cors_preflight` | `--jwt-bypass-cors-preflight` |
| `tunnel_allow_plaintext` | `--tunnel-allow-plaintext` |
| `tls_protocols` with a version below 1.2 | `--tls-protocols` |
| **Where clients get to** | |
| `chained_proxy_health_check` with `to_direct=true` | `--chained-proxy-health-check` |
| `allow_all_destinations`, `allow_internal` with an address of instance metadata | `--allow-all-destinations`, `--allow-internal` |
| `connect_any_port`, `connect_udp_any_port`, also as a range of most ports; `connect_ip_literals` | the flags of those names, `--connect-port`, `--connect-udp-port` |
| a rule or pattern for servers that also finds one that others can name, as `bank.test` is found in `bank.test.evil.example` | `--ignore-hosts`, `--tcp-hosts`, `--quic-hosts`, `--modify-headers`, `--modify-body`, `--map-remote`, `--stickycookie` |
| `serve_plain_http_after_connect`, `filter_connect_answer` set to `false` | `--policy` |
| `strip_alt_svc_h3` of `false`, with interception or a transparent proxy | `--keep-alt-svc-h3` |
| **What requests say** | |
| `forwarded_headers` of `keep`, in a reverse proxy or a relay | `--forwarded-headers` |
| `headers_with_underscores_action` of `allow`, in a reverse proxy or a relay | `--headers-with-underscores` |
| `normalize_path` or `merge_slashes` of `false`, `path_with_escaped_slashes_action` of `keep_unchanged`, in a reverse proxy or a relay | `--no-normalize-path`, `--no-merge-slashes`, `--path-with-escaped-slashes` |
| `allow_chunked_length`, `allow_trace` | the flags of those names |
| **Who is in front** | |
| `trusted_proxies` with half of the Internet or more | `--trusted-proxies` |
| `proxy_protocol_trusted_sources` of `any`, or with half of the Internet or more | `--proxy-protocol-trusted-sources` |
| `quic_without_proxy_protocol` | `--quic-without-proxy-protocol` |
| **Limits** | |
| `global_downstream_max_connections`, `max_connections_per_client` of 0 | the flags of those names |
| `shared_client_addresses` with half of the Internet or more | `--shared-client-addresses` |
| `local_rate_limit_shadow` | `--local-rate-limit-shadow` |
| `request_head_timeout`, `tls_handshake_timeout`, `idle_connection_timeout` of 0 | `--request-head-timeout`, `--tls-handshake-timeout`, `--idle-timeout` |
| `stream_idle_timeout` or `connect_timeout` of 0 | `--stream-idle-timeout`, `--connect-timeout` |
| `max_headers_count` of 0 | `--max-headers-count` |
| limits so high that they are none: `max_request_headers_kb` and the like over 1 MiB; `http2_max_concurrent_streams`, `http3_max_concurrent_streams`, `masque_max_udp_flows`, `decompress_requests_max_bytes`, the WebSocket sizes, and the limits in `Http2Options`, `Http3Options` and `RelayOptions`, from 64 times their default | the flags of those names |
| `max_held_body_bytes` of 0, or of the whole heap or more | `--max-held-body-bytes` |
| `circuit_breakers` with a threshold said to be `unlimited`, not breakers left off | `--circuit-breakers`, `--circuit-breakers-for` |
| `decompress_requests_max_ratio` of 0 | `--decompress-requests-max-ratio` |
| `half_closed_clients` | `--half-closed-clients` |
| `fault_header_control` | `--fault-header-control` |
| **What one client gets of another** | |
| `cache_single_user` | `--cache-single-user` |
| `use_shared_server_connection_pool`: a client gets connections that others may have logged in on (NTLM, Negotiate) | `--shared-pool` |
| `stickycookie_shared` | `--stickycookie-shared` |
| `http3_0rtt` | `--http3-0rtt` |
| **Admin API, statistics and records** | |
| `admin_insecure`, on an address that is not loopback | `--admin-insecure` |
| `stats_address`, if it is not loopback | `--stats-address` |
| `log_query_values`; in Java, `HttpLogger.redactNothing` | `--log-query-values` |
| **Servers that are trusted** | |
| `mitm_trust_all` | `--mitm-trust-all` |
| in Java, an agent whose `trust` takes any certificate | none |
| in Java, a chained proxy whose `verifiesHostName()` is `false`: logged when the first one is connected to, and not in the admin API's list | none |

- Each is logged once at the start, at WARNING, by `org.microproxy.impl.SecurityWarnings`. A clone logs only what the first
  proxy did not. In a program that means it, turn that logger off.
- What a [preset](guides/protocol-policies.md) turns off is named setting by setting. A field that you set to its safe value yourself is not.
- A trust manager or a `MitmManager` of your own is not looked into.
- The list has the certificates and trust that the proxy saw as it started. Reading it asks nothing and reloads nothing.
- A setting is named where it counts: a limit of HTTP/2 or HTTP/3 only if clients can speak it to the proxy.
- `--allow-hosts` is not warned of: it says which sites to open, and all others stay closed, as without `--mitm`.

</details>

## Exposure: who can use the proxy

An open proxy, one that strangers can send their traffic through, is found and abused within hours. So the launcher refuses
to start a proxy that listens beyond this machine and asks nobody for a login:

```console
$ java -jar microproxy.jar --server
microproxy: anyone who can reach 0.0.0.0:8080 could use this proxy without a login: add
--proxy-auth-file <file>, with --listener-cert and --listener-key so that no password crosses
the network in clear text, or leave out --server and --address to listen on loopback, or add
--allow-open-proxy (allow_open_proxy=true) if that is meant
```

- **A login is** `--proxy-auth-file`, [`--listener-client-ca`](guides/forward-proxy.md#client-certificates), a script's [`authenticate`](guides/scripting.md#authenticating-clients), or
  [`--ext-authz`](guides/external-authorization.md) without `--ext-authz-failure-mode-allow`. A script's `filter_config`
  can [turn `--ext-authz` off](guides/scripting.md#per-route-filter-config) for a request, which then needs no login: the proxy logs a warning when both
  are there.
- **A public CA is none.** Anybody can get a certificate from a CA that the JDK trusts, or from one that it certified. So
  `--listener-client-ca` with such a CA does not count, and logs a warning.
- **`--allow-open-proxy`** (`allow_open_proxy=true`) is for a network that only your clients can reach. It logs a warning.
- **Reverse proxies and relays** start: they reach the servers of their configuration only. A relay names its backends that
  have no [access rule](guides/reverse-tunnels.md#per-backend-user-access) in a warning.
- **An agent** needs no port. One that listens beyond loopback is refused, as it would be a way round the relay.
- **From Java** nothing is checked: your code decides.

- **Authentication** covers HTTP and [SOCKS5](guides/socks.md#authentication) clients. A
  [script that authenticates](guides/scripting.md#authenticating-clients) refuses when it fails.
- **PROXY protocol** needs `--proxy-protocol-trusted-sources`, the addresses of your load balancers. A header from any other
  peer closes its connection. `any` believes everyone: use it only where nothing but your load balancers can connect.
- **The admin API** can drain and stop the proxy. `--admin-insecure` opens it without a token, and logs a warning.
- **The statistics** are read-only, but need no token, and name servers, backends and users. `--stats-port` serves them on
  loopback only. Give `--stats-address` for another address, and let in only what reads them.

<details markdown>
<summary>What else protects the admin API, and how to log the real peer</summary>

- On loopback it answers only when the `Host` is a loopback name, against DNS rebinding.
- It refuses a `POST` with an `Origin`, as a browser's has.
- `/config_dump` and `/server_info` hide secrets.
- `%DOWNSTREAM_DIRECT_REMOTE_ADDRESS%` logs the TCP peer, whatever a PROXY header says
  ([PROXY protocol](guides/forward-proxy.md#proxy-protocol)).

</details>

## Which servers clients can reach (SSRF)

The proxy does not connect to internal addresses unless you allow them. A client gets `403`. This holds for every way out:
HTTP, `CONNECT`, SOCKS, WebSockets, CONNECT-UDP, transparent QUIC, health checks and external authorization.

```bash
java -jar microproxy.jar --allow-internal 10.20.0.0/16 --allow-internal api.internal
```

```java
MicroProxy.bootstrap()
        .withDestinationPolicy(DestinationPolicy.builder()
                .allow("10.20.0.0/16")             // an address or CIDR block
                .allowHost("api.internal")         // any address this name resolves to
                .build())                          // or DestinationPolicy.permitAll()
        .start();
```

| To | Flag | [`DestinationPolicy`](java-api.md) builder |
|---|---|---|
| allow an internal address or block | `--allow-internal 10.20.0.0/16` | `allow` |
| allow an internal name | `--allow-internal api.internal` | `allowHost` |
| allow everything | `--allow-all-destinations` | `DestinationPolicy.permitAll()` |
| refuse an address or block | `--deny-destination 198.51.100.0/24` | `deny` |
| refuse a name, or a domain | `--deny-destination '*.api.example.com'` | `denyHost` |

- **The address is judged, not the name**, each time a connection is made. A name that answers with a public address first
  and `127.0.0.1` later (DNS rebinding) is refused.
- **Every address of a name is judged on its own** before it is [tried](guides/upstream-resilience.md#names-with-several-addresses).
  If the first is refused, so is the name. A later one that is refused is passed over, counted and logged.
- **An allowed name never opens instance metadata.** Only a block does: `--allow-internal 169.254.169.254/32`.
- **The proxy's own ports stay closed**, even with `--allow-all-destinations`: its listener, admin, stats and tunnel ports.
  So do `0.0.0.0` and `::`.
- **What you configured is allowed**, such as a reverse proxy's upstream. A filter or script that picks another address is
  judged.
- **Names of internal hosts do not leak.** A name that resolves to a refused address is answered as an unknown name, `502`.
  The [log](#what-is-logged) has the reason.

> **A chained proxy looks up names itself.** MicroProxy then sees no address, and can judge only the name, or an IP
> literal. Make sure the chained proxy does not relay into the network behind it.

> **A proxy that a filter or script picks is judged as well.** Only those of an `UpstreamProxyManager`
> (`--upstream-proxy`, `--upstream-https-proxy`, `--env-proxy`) count as configured. Allow the others with
> `--allow-internal` if they are on an internal network.

<details markdown>
<summary>Every address and name that is off limits</summary>

| Kind | Addresses |
|---|---|
| This host, loopback | `0.0.0.0/8`, `127.0.0.0/8`, `::`, `::1` |
| Link-local, instance metadata | `169.254.0.0/16`, `fe80::/10`, `168.63.129.16/32` |
| Private | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7` (with `fd00:ec2::254`), `fec0::/10` |
| Tests and documentation | `198.18.0.0/15`, `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:2::/48`, `2001:db8::/32`, `3fff::/20` |
| Reserved | `192.0.0.0/24`, `192.88.99.0/24`, `240.0.0.0/4`, `100::/64`, `2001:10::/28`, `5f00::/16` |
| Multicast, broadcast | `224.0.0.0/4`, `ff00::/8`, `255.255.255.255` |
| Names | `localhost`, `*.localhost`, `*.local`, `*.localdomain`, `*.internal`, `*.home.arpa`, `ip6-localhost`, `ip6-loopback` |

An IPv6 address that holds an IPv4 one is judged by the IPv4 one: mapped (`::ffff:127.0.0.1`), translated
(`::ffff:0:0:0/96`), compatible, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`) and Teredo (`2001::/32`).
An allowed IPv4 block allows those forms. An allowed IPv6 block never does.

A name never opens these metadata addresses: `169.254.0.0/16`, `fe80::/10`, `fd00:ec2::/32`, `168.63.129.16`,
`100.100.100.200`, `192.0.0.192`, `fd20:ce::254`, `fd00:c1::a9fe:a9fe`, and the IPv6 forms of the IPv4 ones. The same
holds for a configured destination: a reverse proxy to `http://169.254.169.254` needs the block.

</details>

<details markdown>
<summary>How a host is read before it is judged</summary>

- `user@host` is refused. A client's percent-encoded host, or one that is not ASCII, [gets a `400`](guides/forward-proxy.md#request-targets)
  before that.
- In a host that a filter or script chose, percent-encoding is decoded once, and refused if anything is still encoded. A name
  that is not ASCII goes through IDNA.
- A trailing dot is removed.
- A host whose last label is a number is an IPv4 address: `2130706433`, `0x7f.1`, `0177.0.0.1`, `127.1`. The C
  library (`inet_aton`) and Java read some differently, so every reading is judged. Any form but plain dotted decimal is
  refused.
- An address that `proxyToServerResolutionStarted` returns is judged too, and so is what a DNS-over-HTTPS resolver answers.
- A refused `CONNECT`, HTTP/2 or HTTP/3 stream or CONNECT-UDP request also gets `403`. A SOCKS client gets "connection not
  allowed", or "host unreachable" for a name.
- **Block an address with `--deny-destination`, not with a rule on the host's text.** `[::ffff:192.0.2.1]` reaches `192.0.2.1`,
  and only the policy knows that they are one address.
- An IP literal, or a reserved name such as `localhost`, gets `403`, as it needs no lookup.

</details>

<details markdown>
<summary>What counts as configured</summary>

A reverse proxy's upstream (`--reverse`, `--mode reverse:...`, `withReverseProxy`), an agent's target, its TCP host and
`--tunnel-tcp-ports`, and the health checks of those. Also the proxies of an `UpstreamProxyManager`, a request mirror's own
target, the external authorization service, and a DNS or DNS-over-HTTPS resolver.

- Exactly that `host:port` is allowed. HTTP/3 and CONNECT-UDP may use only the port of the same number, so a port that a
  server advertises with `Alt-Svc` is judged.
- A mirror target chosen per request (`RequestMirror.choose`, `req.mirror`) is judged. If refused, no copy is made.
- An upstream that is the proxy's own address fails at startup if the port is given, else it gets `403`.
- `destination.allowed_by_operator` counts each connection that needed an allowance. The log has it at debug level, with
  `allowed_by_cidr` or `allowed_by_host`.

</details>

### Allow an address for one request

An application that embeds the proxy can open more for a single request, with `HttpFilters.destinationAllowance()` or the
builder's `destinationAllowance(...)`. Return a `DestinationPolicy.Allowance` from your own data. Never build it from the
request, its headers or a script.

- **Nothing else limits how wide it is.** `0.0.0.0/0` opens every internal IPv4 range but those below, and any IPv4 address
  to `CONNECT`. If others can edit your list, check its entries.
- **It never opens** instance metadata, link-local, loopback, `0.0.0.0/8`, `::`, the proxy's own ports, or anything on the
  denylist. Put there what must never be reached.
- **A filter that keeps responses** must not store what was fetched under an allowance, or must keep it apart
  (`FlowContext.getDestinationAllowance()`). The [HTTP cache](guides/caching.md) does not store it.

<details markdown>
<summary>Where it applies, and what is logged</summary>

- It applies to every address judged for that request: the resolver's, one from `proxyToServerResolutionStarted`, the one
  connected to, a chained proxy's, and IP literals.
- In an `HttpFiltersChain`, the allowances add up. If the hook throws, it counts as `Allowance.NONE`.
- A connection opened under an allowance is never reused by a request without it. A `CONNECT`'s allowance does not carry
  over to the requests inside.
- Each new connection is an INFO line with `reason=allowed_by_exchange`, the client and the user. A request on an open
  connection adds none.
- `destination.allowed_by_exchange` and `destination.allowed_by_operator` count them for the whole proxy. Use the lines to
  count by user.

</details>

### Keep clients away from your own hosts

A proxy inside your platform can be asked to send a client's request back into it, where it looks internal. List what it
must never reach:

```bash
java -jar microproxy.jar \
    --deny-destination auth.example.com --deny-destination '*.api.example.com' \
    --deny-destination 198.51.100.0/24 --deny-destination 2001:db8:77::/48
```

- **It beats every allowance**, `--allow-all-destinations` included. Only the proxy's own connection to a destination you
  configured is exempt.
- **`*.example.com` includes `example.com` itself.** In `--allow-internal` it does not.
- **List the addresses too, not only the names.** A client that reaches your platform by its IP address can still put any
  name in the `Host`. Keep `CONNECT` to IP addresses refused, as it is by default.
- **Through a chained proxy, only names and IP literals are compared**, as the chained proxy does the lookup.
- **Write international names as A-labels**, such as `xn--strae-oqa.example`. A name in Unicode stops the start, as browsers
  and Java convert some, such as `straße`, differently.

<details markdown>
<summary>What is compared, the answers, and the exemption</summary>

- A name is compared before it is looked up, in lower case and without its trailing dot. `.example.com` is the same as
  `*.example.com`.
- An address is compared on every connection, in its IPv6 forms too. A name you did not list that resolves into a listed
  block is refused as well.
- A listed name or IP literal gets `403`. Another name that resolves into a listed block gets `502`, as if unknown.
- `destination.denied.own_platform` counts both.
- A configured destination that is also listed logs a warning at startup. The exemption is for the proxy's own connection to
  that `host:port`. A client, filter or script that names the same one is refused.

</details>

### Which `CONNECT`s are accepted

A `CONNECT` asks for a raw tunnel, so its port and form are limited as well as its address.

| Refused | Allow it with | Builder |
|---|---|---|
| any port but `443` | `--connect-port 8443`, `--connect-port 8000-8100`, `--connect-any-port` | `connectPort`, `connectPorts`, `connectAnyPort` |
| CONNECT-UDP to any port but `443` | `--connect-udp-port`, `--connect-udp-any-port` | `connectUdpPort`, `connectUdpPorts`, `connectUdpAnyPort` |
| an IP address, `203.0.113.7:443` | `--connect-ip-literals`, or an `--allow-internal` block that covers it | `connectIpLiterals` |

This covers `CONNECT` over HTTP/1, HTTP/2 and HTTP/3, and SOCKS. `--allow-all-destinations` opens neither ports nor IP
addresses.

<details markdown>
<summary>What the rules do not cover, and their names in stats and properties</summary>

- Requests with a full URI (`GET http://host:8080/`) are judged by address alone.
- The proxy's own `CONNECT`s, for transparent TLS and `tcp://` reverse proxies, are not limited by port. Nor are the ports
  of `--tunnel-tcp-ports`.
- An IP address in a transparent connection's SNI is refused like any other.
- Every spelling of an address counts (`2130706433`, `0x7f.1`, `[::1]`). A name you allowed and
  `--allow-all-destinations` do not cover IP addresses.
- The port is checked before the name is looked up. An accepted address is still judged by the policy.
- The refusals count as `connect_port` and `connect_ip_literal`, and a SOCKS client gets "connection not allowed".
- Properties: `connect_port`, `connect_any_port`, `connect_udp_port`, `connect_udp_any_port`, `connect_ip_literals`,
  `deny_destination`.

</details>

### Who picks the server

| Mode | The server comes from | Mind |
|---|---|---|
| Forward proxy | the client, within the policy | Refuse more with a filter, a script or a [`BlockList`](guides/addons.md). |
| [Reverse proxy](guides/reverse-proxy.md) | your configuration. `CONNECT` is refused. | |
| [Transparent](guides/transparent-mode.md) | the SNI or the `Host` | Only the clients it serves may be able to reach it. |

No other header picks a server: not `X-Forwarded-Host`, `Forwarded`, `X-Original-URL`, `Referer` or `Via`. Only your filter
or script can move a request.

> **`https://` requests without `CONNECT` are open to the proxy.** It fetches them over TLS by default. Host rules and
> `proxyToServerAllowMitm` do not apply to them, and on a plain listener the request crosses the network in clear text. Turn
> this off with `--no-originate-tls` ([TLS origination](guides/forward-proxy.md#tls-origination-https-uris-without-connect)).

<details markdown>
<summary>Headers that were checked, and the one exception</summary>

These change nothing, and each has a test:

- `X-Forwarded-Host`, `X-Forwarded-Server`, `X-Forwarded-Uri`, `X-Original-URL`, `X-Rewrite-URL`
- `X-Host`, `X-HTTP-Host-Override`, `Forwarded` with `host=`, `Destination`, `Origin`, `Referer`, `Via`
- a `Host` that differs from the request's URI or its `CONNECT` target

With `--allow-requests-to-origin-server` (transparent HTTP), a request without a full URI goes to its `Host`. The policy
judges it.

</details>

### Deploying a proxy others can use

The policy is one layer, inside the process. Back it with the network:

- **Deny internal ranges there too.** Keep the proxy's host from instance metadata, pod and service ranges and the control
  plane. Open only what it needs.
- **Limit instance metadata.** Where your platform can, require session tokens and set the response hop limit to 1.
- **Give the proxy a resolver without your internal zones.** What it cannot answer it cannot reveal.
- **Deny internal ranges with public addresses** with `--deny-destination <cidr>`. The policy knows the private ranges, not
  yours.
- **Do not rely on lists of names.** Anyone can point a name of theirs at any address, and DNSSEC does not stop it. Deny
  addresses, and use names only to refuse more.

### Host and SNI consistency

Inside an opened HTTPS session, a request must name the server the session is for. Another `Host` or `:authority` gets `421
Misdirected Request`, before authentication and filters, and reaches no server. The client can retry on a new connection.

A client that must send another name needs a `CONNECT` of its own for it. For a session to an IP address, the name is the
one in the SNI. **Without SNI, any name passes there:** the policy judged the address.

<details markdown>
<summary>What is compared in each mode</summary>

| Path | It connects to | The `Host` must name | TLS name and certificate |
|---|---|---|---|
| forward proxy, full URI | the URI's host | nothing: the URI's replaces it, before filters and logs see the request. Over HTTP/2 and HTTP/3, a `Host` other than `:authority` is malformed. | the URI's host |
| opened `CONNECT` or SOCKS | the target | the target, else `421` | the target's host. The client's SNI if the target is an IP address. |
| transparent TLS | the SNI's host, on `--transparent-tls-port` | the SNI's host, else `421` | the SNI's host |
| transparent HTTP | the `Host`, for each request | itself | none |
| reverse proxy | your upstream | nothing: it is replaced, unless `--keep-host-header` | the upstream's host |
| [groups, inbound](guides/groups.md#whose-a-connection-is) | one of the group's own servers | the server name, else `421` | the cluster's server |
| relay | the tunnel its route picks | nothing: it is kept, and only picks a route | the agent's own |

- Case, one trailing dot and IDNA are ignored. A missing port is the session's.
- The port is not compared on a transparent listener, over HTTP/3 or with inbound groups.
- A filter that rewrites the URI (`map_remote`, `req.uri`) may move the request. The policy judges the new destination.
- `host.mismatch` and `host.mismatch.<where>` (`mitm`, `transparent_tls`, `transparent_quic`, `group`) count them.

**A server connection is for one origin**, one set of TLS settings and one allowance. An HTTP/3 connection learned from
`Alt-Svc` serves only the origin that advertised it.

With `--http2-coalesce`, off by default, a connection may carry another
name that passes the policy, the certificate check and the TLS settings. DNS must put it at the same address, or the server
must name it in an `ORIGIN` frame ([Connection coalescing](guides/http2.md#connection-coalescing)).

</details>

### Redirects

The proxy passes a server's redirect to the client, and follows none in the calls it makes itself. There, a `3xx` is the
answer, or a failure.

<details markdown>
<summary>Which calls these are</summary>

Health checks, a mirror's copies, external authorization, DNS over HTTPS, OTLP export and an agent's tunnel. An
`HttpClient` that follows redirects is refused by `ExternalAuthorization.Builder.httpClient`: use `Redirect.NEVER`.

</details>

## Who the client is

Logs, limits, filters, scripts, [external authorization](guides/external-authorization.md) and
[credentials](#credential-binding) all use one client address, `FlowContext.getClientAddress()`. It is the first of these:

1. **What a trusted hop says.** Name your load balancers with `--trusted-proxies` (`withTrustedProxies`). The client is the
   right-most address in their header that is not itself trusted.
2. **The PROXY header's source**, if one was [accepted](guides/forward-proxy.md#proxy-protocol).
3. **The TCP peer.**

```bash
java -jar microproxy.jar --server --listener-cert fullchain.pem --listener-key privkey.pem --proxy-auth-file users.txt \
    --trusted-proxies 10.0.0.0/8 --trusted-proxy-header x-forwarded-for
```

- With no trusted hop, the default, these headers are never read. A client cannot give itself an address.
- **Name the header your hops write**, with `--trusted-proxy-header` (`withTrustedProxyHeader`): `x-forwarded-for`, the
  default, or `forwarded`. Clients can write the other one, so it is never read.
- A forward proxy passes both headers on as it got them. A reverse proxy [writes its own](#what-your-servers-are-told).
- **`X-Forwarded-Proto`** from a trusted hop says whether its client used `https`, for a reverse proxy's
  [`scheme:` routes](guides/reverse-proxy.md#send-http-to-https). The hop must write it, not pass on the client's.

<details markdown>
<summary>How the header is read, and which API shows which address</summary>

- It is read for each request and each HTTP/2 or HTTP/3 stream, as a hop may mix clients on one connection.
- It is read from the right. If every address is trusted, the left-most is the client.
- An entry that is not a plain address ends the walk, and the hop that vouched for it is the client. Such entries are
  `unknown`, `_hidden`, an empty one, a host name, a number, or a bad port (`0080`, `+80`, `0`, over 65535).
- IPv4 is dotted decimal without leading zeros. IPv6 is standard text, in brackets in `Forwarded`. A port may follow:
  `203.0.113.9:4711`, `[2001:db8::1]:4711`. Nothing is looked up.
- In `Forwarded`, an element that is no list of `name=value`, or that has two `for=` or two `proto=`, ends the walk too. Other
  names are not looked at: `host=` may be empty, and `by=` may come twice.
- Lines are read from their end as well. A hop may append to what the client sent without checking it: a quote the client
  leaves open does not hide the hop's own part.
- Only the last 64 entries are read.
- `getDirectClientAddress()` (`%DOWNSTREAM_DIRECT_REMOTE_ADDRESS%`) is the TCP peer.
- `ClientDetails.getClientAddress()` is the connection's: the PROXY header's source, else the peer.
- Access logs show the client as `%DOWNSTREAM_REMOTE_ADDRESS%`.

</details>

### What your servers are told

Servers believe `X-Forwarded-For` and its like, for limits, logs, admin pages and links. Any client can write them. So a
[reverse proxy](guides/reverse-proxy.md) and a [relay](guides/reverse-tunnels.md) say themselves who the client is, and pass
on nothing that a client says of itself:

```console
$ curl http://proxy.example/ -H 'X-Forwarded-For: 10.0.0.1' -H 'X-Real-IP: 10.0.0.1' -H 'X-Forwarded-Host: evil.example'
# the server gets
X-Forwarded-For: 203.0.113.9
X-Forwarded-Proto: http
```

- **Removed**, in the header and the trailer of a request: every `X-Forwarded-*`, `Forwarded` and `X-Real-IP`, also with `_` for `-`.
- **Set:** `X-Forwarded-For` with the client address from above, without its port, and `X-Forwarded-Proto` with `http` or `https`.
- **From a trusted proxy**, the addresses it vouches for stay, and its own is added at the end. What stood left of the
  client's address was the client's claim, and goes. Its `X-Forwarded-Host` and other `X-Forwarded-*` stay as they are,
  **also what a client sent and the trusted proxy only passed on**. It must write or remove them itself.
- **With `--trusted-proxy-header forwarded`** all this is said in `Forwarded` instead, as `for=203.0.113.9;proto=http`.
- **Your filters and scripts come after this.** They see these headers, and what they set goes to the server.
- **Every server gets the client's address**, one of a third party too, and so does a [mirror](guides/mirroring.md). `none` tells
  it to nobody.
- **Two of these proxies in a row:** name the outer one in the `--trusted-proxies` of the inner one. Else the inner one tells the
  server that the outer one is the client.

| `--forwarded-headers` (`forwarded_headers`, `withForwardedHeaders`) | |
|---|---|
| `set`, the default | as above |
| `none` | no such header goes to the server, a trusted proxy's neither |
| `keep` | they pass as they came, and the proxy adds none. Insecure: any client can claim any address. Logs a warning |

**The host the client asked for** goes as `X-Forwarded-Host` if a [route](guides/reverse-proxy.md#several-upstreams-routes-and-clusters)
is for that host, without the port. Any other name is the client's choice, and a server that builds links from it, such as in a mail to
reset a password, would send your users to an attacker's site. `--forwarded-host` (`forwarded_host`, `withForwardedHost`) sends it all the same.

**Other headers that servers believe pass unchanged**, as the proxy cannot know which yours go by: `Remote-User`, `X-Remote-User`,
`X-Auth-Request-User`, `True-Client-IP`, `CF-Connecting-IP`, `X-Client-IP`. If your server reads one, remove the client's:

```bash
java -jar microproxy.jar --server --reverse http://127.0.0.1:9000 --modify-headers '|Remote-User|'
```

[External authorization](guides/external-authorization.md) does that for the headers it sets. A client's certificate in a header has
[a rule of its own](guides/forward-proxy.md#client-certificates).

## Credential binding

`--proxy-auth-file <file>` (`proxy_auth_file`) reads one `user:password` a line. You can bind each to where it may be used
from and what it may reach. Without a binding, it works from any address, to any server the policy allows.

```text
# anyone on the team, from anywhere
alice:s3cret
# only from the office and the VPN, only to the API and its CDN, only on the web ports
bob:hunter2  source=203.0.113.0/24,198.51.100.7  upstream=api.example.com,*.cdn.example.com  ports=443,8000-8100
# a service that may reach one database host and nothing else
batch:pw-with spaces  upstream=db.example.com ports=5432
```

| Key | Takes | The credential works only |
|---|---|---|
| `source=` | addresses, CIDR blocks | from these [client addresses](#who-the-client-is) |
| `upstream=` | names, `*.suffix`, addresses, CIDR blocks | to these servers. `*.suffix` leaves out the suffix itself. |
| `ports=` | ports, ranges | to these ports |

A binding only narrows what the [policy](#which-servers-clients-can-reach-ssrf) allows. The database above also needs
`--connect-port 5432`. In Java, use `BasicCredentials.load(path)`, or `BasicCredentials.builder()` with
`CredentialBinding.builder()`.

- **Any bound credential makes every request need its password.** One without gets `407`. The same holds for requests from a
  `--trusted-proxies` hop.
- **A credential bound to addresses shares server connections** only with credentials that have the same `upstream=` list. A
  connection already open for another may go to an address of the name that this one may not reach.
- **Through a chained proxy, that proxy looks the name up itself.** The binding judges the address this proxy finds. Whoever
  runs the name's DNS can answer the two differently: bind to names there, or let the chained proxy decide.
- **An upstream list says nothing about a relay's requests**, which go down its agents' tunnels. Source blocks do apply
  there. A relay has [settings of its own](guides/reverse-tunnels.md).
- **Transparent QUIC flows carry no credentials.**

<details markdown>
<summary>The file's rules</summary>

- UTF-8, split at the first `:`. Blank lines and lines that start with `#` are skipped, and so is a byte order mark.
- Bindings are read from the end of the line, each key once, separated by spaces or tabs.
- A password may contain spaces. On a line with bindings it cannot end in one, nor in a word that starts with one of the
  keys.
- A user name cannot start or end with a space. IPv6 addresses have no brackets: `upstream=2001:db8::/32`.
- A bad line, a user named twice, an empty password and the user `other` stop the start, with the line number.
- Passwords are kept as SHA-256 digests and compared in constant time, with a dummy comparison for unknown users.

</details>

<details markdown>
<summary>When a request is authenticated, and what a refusal looks like</summary>

- Otherwise an HTTP/1 connection is authenticated by its first request, and again when a request brings another
  `Proxy-Authorization`. If that one fails, the connection is not authenticated any more.
- HTTP/2 and HTTP/3 streams each authenticate. Requests inside an opened session have their `CONNECT`'s credential. SOCKS
  and transparent connections keep what their handshake decided.
- A wrong source gets `403`, not `407`, as asking again would not help. It counts in
  `destination.denied.credential_source`.
- A wrong server or port gets `403` and counts in `destination.denied.credential_upstream`. A name whose address is outside
  your blocks gets `502`, as if unknown.
- If a chained proxy looks up the name, MicroProxy looks it up too, to compare it with your blocks. If that fails, the
  request is refused.
- Destinations you configured for the proxy itself are not checked against a credential.
- A transparent QUIC flow that your authenticator accepted anyway is held to its user's source blocks and upstream list.

</details>

**Watch each credential.** `credential.<name>.rq_total`, `rq_denied`, `rx_bytes` and `tx_bytes` count its traffic. Alert on
a sudden jump, such as in `rate(envoy_credential_rq_total[5m])`, or on anything in `credential.other`, which holds every other user.

<details markdown>
<summary>How many series there are</summary>

Only configured credentials get series, at most `--stats-max-clusters` (100 by default). The rest count in `other`, so
made-up names cannot create any. The label is `microproxy_credential` ([stats](reference/stats.md)), and series start at 0.

</details>

## Request parsing

The proxy refuses malformed messages and writes every message it forwards anew. Its own error answers are short
plain text and never repeat the request. `withLittleProxyCompatibility()` relaxes none of this but the count of header fields.

| Limit | Default | Over it |
|---|---|---|
| Request line, `max_initial_line_length` | 8192 bytes | `414` |
| HTTP/1 head, `max_header_size` | 16384 bytes | `431` |
| Header fields, `max_headers_count` | 100 | `431`. A server's response gets `502`. |
| Head on every protocol, `max_request_headers_kb` | not set | `431` |

[Header limits](guides/protocol-policies.md#header-limits) has the details, and [Configuration
properties](reference/properties.md) the settings, `max_chunk_size` (16384) included.

### Paths that hide from your rules

A rule that protects `/admin` can be passed with `/a/../admin`, `/a/..;/admin`, `/a/..\admin`, `/%61dmin`, `//admin` or
`/admin%2Fx`, if the server reads those as the same path.

- **A reverse proxy and a relay** rewrite paths to one spelling before anything looks at them, and answer `400` to escaped
  slashes ([Path normalization](guides/reverse-proxy.md#path-normalization)).
- **A forward proxy** sends paths on as they came. It may not change them (RFC 9110, section 7.7): the server is somebody
  else's, and there `//` and `%2F` can be part of a name, or signed. So decide by the normalized path, and forward the
  original:

| In | Look at |
|---|---|
| `--block-list` | nothing to do: a rule refuses every spelling |
| scripts | [`req.normalized_path`](reference/starlark-api.md#paths-to-decide-by), not `req.path` |
| Java | `HttpUtil.normalizedPath(request)`, not `request.uri()` |
| [external authorization](guides/external-authorization.md) | the header `X-MicroProxy-Normalized-Path`, not the path |

Each has no value for a path that servers read in different ways. Refuse those where a rule forbids something.

### Header names with underscores

Some servers read `X_Forwarded_For` as `X-Forwarded-For`, as both become `HTTP_X_FORWARDED_FOR` in CGI. A client can then send a header that your rule for the hyphenated
name never sees. `--headers-with-underscores` (`headers_with_underscores_action`) decides:

| Value | What happens |
|---|---|
| `allow`, the default of a forward proxy | they pass |
| `drop` (`drop_header`), the default of a [reverse proxy](guides/reverse-proxy.md) and a [relay](guides/reverse-tunnels.md) | they are removed before anything else sees the request |
| `reject` (`reject_request`) | the request gets `400` |

A reverse proxy's servers are yours, and so are its rules. A forward proxy's clients talk to other people's servers, some of
which want such a header (`access_token`, `client_id`) or have it signed, so it passes. If your forward proxy sets or checks
headers for servers of your own, use `drop` there too.

<details markdown>
<summary>Trailers, protocols and counters</summary>

- It covers client requests over HTTP/1, HTTP/2 and HTTP/3, those inside opened sessions included. Responses are not
  checked.
- A refused request reaches no filter, script or authenticator. It is in the access log, with the flag `DPE` and the details
  `unexpected_underscore`.
- An HTTP/1 connection closes after a refusal. HTTP/2 and HTTP/3 connections go on.
- Trailers are treated the same, once the body has been read. A refusal then cuts the request off at the server, and the
  client gets `400`, or a reset if the response has begun.
- The log names what was dropped: the first time as a warning, then at most every ten minutes, and always at debug level
  (`org.microproxy.impl.HeaderNameRules`). Look there when a server answers `401` to a client that sent its token.
- An agent does not drop them: its relay has.
- Only underscores count. A server that takes a dot or another character for a hyphen (`X.User`) needs a rule of its own.
- Counters: `http.<name>.downstream_rq_headers_with_underscores_dropped`, one per field, and
  `http.<name>.downstream_rq_headers_with_underscores_rejected`, one per request.
- In Java it is `withHeadersWithUnderscoresAction`. It can differ by protocol, as in
  `--http1-policy headers_with_underscores_action=reject_request`
  ([policies](guides/protocol-policies.md#connection-stream-and-header-limits)).

</details>

### Connection tokens and protected headers

A `Connection` header tells the next hop which headers to remove. MicroProxy does so as a request arrives, before anything
is added to it. So a client cannot remove a header that a filter, a script or [external
authorization](guides/external-authorization.md) adds. Nor can a server remove one that a filter adds to its response,
such as `Strict-Transport-Security`.

A client could also erase what your load balancer said about it, such as `X-Forwarded-For`. `Connection` is ignored for the
headers that load balancers and login proxies commonly write. **If yours writes others, name them** with
`--protected-headers <list>` (`protected_headers`, `plusProtectedHeaders(...)`). The proxy cannot tell them from ones a
client sent.

<details markdown>
<summary>The protected headers, and what happens to a token</summary>

| Always protected, in requests and responses | Why |
|---|---|
| `Via`, `Date` | the proxy writes them |
| `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie` | logins |
| `Host`, `Content-Length`, `Transfer-Encoding`, `Expect` | where a message goes and where it ends |
| `Content-Type`, `Content-Encoding`, `Content-Range` | what the body is |
| `Cache-Control`, `Pragma`, `Expires`, `Age`, `Vary` | what a cache may keep, and for whom |

| Protected unless you say otherwise | Why |
|---|---|
| `Forwarded`, `X-Forwarded-*`, `X-Original-Forwarded-For`, `X-Real-IP`, `X-Client-IP`, `X-Cluster-Client-IP`, `True-Client-IP`, `Fastly-Client-IP`, `X-Envoy-*`, `X-Azure-*`, `CF-*` | the client's address and what it asked for |
| `Client-Cert`, `Client-Cert-Chain`, `X-Client-Cert*`, `X-ARR-ClientCert`, `SSL-Client-*`, `X-SSL-*` | its certificate |
| `X-Amzn-*`, `X-Goog-*`, `X-MS-Client-Principal*`, `X-MS-Token-*`, `X-Auth-Request-*`, `Remote-User`, `Remote-Groups`, `Remote-Name`, `Remote-Email`, `X-Remote-*` | the user a proxy in front logged in |
| `X-Request-Id`, `X-Correlation-Id`, `traceparent`, `tracestate`, `baggage`, `b3`, `X-B3-*`, `X-Cloud-Trace-Context` | traces and logs |

- **To add** names, list them. A `*` at the end stands for whatever follows: `--protected-headers X-Account,X-Acme-*`.
- **To let clients remove** one of the second table again, put a `-` before it: `--protected-headers -X-Request-Id`.
- `Proxy-Connection` is read the same way. Other headers that either names are removed.
- Filters, scripts and logs do not see the removed headers, nor the names in `Connection`. `close`, `keep-alive`, `Upgrade`
  and the like stay there for them.
- A name that a filter itself writes into `Connection` acts once the last filter has run.
- `Connection` acts in interim answers (`103`) too. Trailers are not looked at.
- The message goes on, without its `Connection` header. `http.<name>.downstream_rq_protected_header_kept` and
  `downstream_rs_protected_header_kept` count each ignored token.
- With `--transparent` alone, only the tokens that name a protected header are removed. Nothing else changes. With filters,
  tracing or chained proxies, the headers and their names go as above. No `Via` is added in either case.
- HTTP/2 and HTTP/3 clients cannot send `Connection`.

</details>

### Loops, `TRACE` and `Max-Forwards`

- **Loops.** The proxy signs each request in its `Via` header. One that comes back gets `508 Loop Detected`.
- **Give each proxy of a chain its own `--proxy-alias`**, if you set one. Two with the same name refuse each other's
  requests. The default is random, `microproxy-` and eight hex digits.
- **`TRACE`** gets `405`. A server that answers it repeats the request, cookies and passwords included. `--allow-trace`
  forwards it.
- **`Max-Forwards`** counts down for `TRACE` and `OPTIONS`. At `0` the proxy answers itself.

<details markdown>
<summary>Exact answers, settings and counters</summary>

- The loop check runs after authentication and before routes and filters. The name is compared without regard to case, and
  comments do not count.
- At `Max-Forwards: 0`, `OPTIONS` gets `200` with `Allow`. `TRACE`, if allowed, gets the request back as `message/http`,
  without `Authorization`, `Proxy-Authorization` and `Cookie`. A value that is not a number gets `400`.
- Settings: `proxy_alias` (`withProxyAlias`) and `allow_trace` (`withAllowTrace(true)`).
- Counters: `http.<name>.downstream_rq_loop_detected`, `downstream_rq_trace_refused`,
  `downstream_rq_max_forwards_answered`.

</details>

### Uninvited protocol switches

A server that answers `101` turns the connection into something else. Whatever the client sends next then reaches the server
past every filter, script and login check. So the proxy lets a `101` through only when it names the one protocol the request
asked for. Any other gets the client a `502`, and the server's connection is closed.

- The proxy asks servers for `websocket` only. `h2c` and other names in the client's `Upgrade` are left out, with
  `HTTP2-Settings`, and the request is answered in HTTP/1.1. For another protocol, use a `CONNECT` tunnel.
- **With `--transparent`** and a filter, a script, a login or TCP hooks, `h2c` and `HTTP2-Settings` are left out too. Other names
  go on, and a switch to one of them other than `websocket` gets a `502`.
- **With `--transparent` and none of those**, the client's `Upgrade` is sent on as it is, and what follows is relayed unread. So
  [the destination rules](#which-servers-clients-can-reach-ssrf) judge the first request only.

### Request smuggling

Two servers that disagree on where a request ends can be tricked into reading one request as two. MicroProxy refuses
requests that could be read in two ways, and its tests send them over HTTP/1.1, HTTP/2 and HTTP/3 (`SmugglingCorpusTest`).

**A request with both `Transfer-Encoding` and `Content-Length`** is the classic case, and gets `400`.
`--allow-chunked-length` accepts it for old clients that send both. The `Content-Length` is dropped, and the connection
closes after the response.

> **Use HTTP/2 to servers you do not trust.** An HTTP/1.1 server that sends more than it was asked for can have the extra
> bytes read as the answer to a later request. The proxy looks for them before each request, but cannot catch them all,
> least of all over TLS. With `withSharedServerConnectionPool`, that later request can be another client's.

<details markdown>
<summary>Refused and corrected in HTTP/1.1 requests</summary>

Refused with `400`:

- `Content-Length` values that differ or are malformed: signs, hex, overflow, or `,` alone
- a transfer coding that does not end in `chunked`, or has it twice, or is in an HTTP/1.0 request
- a space before a header's colon, a folded header, a bare CR or LF in the head or a chunk size line, NUL
- a chunk size that is not 1 to 15 hex digits, or a chunk longer than its size

Corrected:

- `Content-Length` values that agree, as a list or repeated, become one number.
- `Transfer-Encoding` becomes one header without empty entries. Chunk extensions are dropped.
- A `Host` that differs from a full URI is replaced by the URI's.
- Only spaces and tabs count as space around a value: a vertical tab before `chunked` is part of the value.

A `GET` with a body, or with `Expect: 100-continue`, is framed as any other request.

</details>

<details markdown>
<summary>Refused in HTTP/2 and HTTP/3 requests</summary>

The stream is reset (`PROTOCOL_ERROR`, `H3_MESSAGE_ERROR`), and the server gets nothing, for:

- `connection`, `keep-alive`, `proxy-connection`, `transfer-encoding`, `upgrade`, or `te` other than `trailers`
- NUL, CR or LF in a header, or a name in upper case or with a colon, space or `(`
- pseudo-headers that are repeated, unknown or after a regular header
- a bad `:method` or `:scheme`, a `:path` that is empty or has a space, or a `CONNECT` with `:path` or `:scheme`
- a body whose length differs from `content-length`

</details>

<details markdown>
<summary>With --allow-chunked-length, exactly</summary>

- Settings: `allow_chunked_length`, `withAllowChunkedLength(true)`.
- Only for HTTP/1.1, with `chunked` once and last, a valid `Content-Length`, and no `CONNECT` or `Upgrade`.
- The body is read by its chunks. The `Content-Length` is gone before filters see the request.
- Find them with `FlowContext.isChunkedWithContentLength()`, `%MP_CHUNKED_LENGTH%` and `downstream_rq_chunked_length`.

</details>

<details markdown>
<summary>Servers' responses, and how late bytes are looked for</summary>

- A response with both headers is read by its chunks, and its connection is not reused.
- `chunked` twice, bad `Content-Length` values, or a space before a colon get `502`.
- A connection with bytes waiting after a response is not reused. The proxy looks when it takes a connection from the pool,
  again right before the next request, and every 25 ms while it is idle.
- Bytes that arrive between the last look and the request cannot be told from its answer.
- Over TLS, only what the TLS layer has already read can be seen.

</details>

<details markdown>
<summary>Closing a connection while the client still sends</summary>

After an early answer, such as `400` or `408`, the proxy sends the response and then reads and drops what the client still
sends. It does so for at most 2 seconds and 1 MiB. Closing at once could destroy the response before the client reads it.

</details>

## Denial of service

Every input has a limit. A client that exceeds one loses its stream or connection, and the proxy goes on. So have the
[number of client connections and the memory they hold](#client-connection-limits).

| Input | Limit | More |
|---|---|---|
| HTTP/1 request head | 30 seconds in all, then `408`. `--request-head-timeout 0` turns it off. | [Timeouts](guides/protocol-policies.md#request-and-stream-timeouts) |
| Idle connections and tunnels | 70 seconds, `--idle-timeout` | [Flags](reference/cli.md) |
| TLS handshake, QUIC's too | 10 seconds, `--tls-handshake-timeout`, and a ClientHello of 64 KiB | [ClientHello](guides/mitm.md#deciding-what-to-intercept-the-clienthello) |
| HTTP/2 | streams, headers, flow control, and floods such as Rapid Reset and PING | [HTTP/2 limits](guides/http2.md#limits) |
| HTTP/3 | streams, headers, flow control, and floods of unknown frames and streams | [HTTP/3 limits](guides/http3.md#limits) |
| SOCKS handshake | the TLS handshake timeout for all of it | [SOCKS hardening](guides/socks.md#hardening) |
| Names to look up | 10 seconds each. 256 at once, and 32 for one client. Then they wait, or get `503`. | [Name lookups](#name-lookups) |
| WebSocket messages | 16 MiB, joined or decompressed. Then the connection closes with 1009. | [WebSockets](guides/websockets.md) |
| Bodies that filters read | 64 MiB decoded. A buffered request over the filter's limit gets `413`; a response passes unread, or gets `502` if a filter or script [insists](reference/starlark-api.md#large-bodies). | [Bodies](guides/rewriting-bodies.md) |
| Interim responses of a server | 100 for a request, and the bytes of one head for all of them, then `502` | details `proxy_failure:too_many_interim_responses` |
| All bodies held whole together | a quarter of the heap, `--max-held-body-bytes` | [Bodies held whole](#bodies-held-whole) |
| QUIC and CONNECT-UDP flows | clients, flows per address and queues. Datagrams over it are dropped. | [QUIC](guides/transparent-mode.md#transparent-quic), [CONNECT-UDP](guides/masque.md) |
| QUIC messages | `--quic-max-message-size`, then the stream is reset | [Framing](guides/quic-hooks.md#quic-message-framing) |
| Scripts | steps, time and memory for each call. No files, network or processes. | [Budgets](reference/starlark-api.md#script-budgets) |

<details markdown>
<summary>The floods, by name</summary>

- HTTP/2 is on by default over TLS (`--no-http2`, `--no-http2-upstream`). Its limits cover CONTINUATION, HPACK, flow
  control, Rapid Reset (CVE-2023-44487), and floods of PING, SETTINGS, RST_STREAM, WINDOW_UPDATE and empty frames. Stalled
  writes time out.
- HTTP/3 covers QPACK and Rapid Reset too. With many handshakes under way it checks addresses with a Retry first, so that
  forged ones cannot take the places of others.
- A WebSocket frame over 1 MiB passes through without being held in memory.
- A Brotli body with bytes after its end, or a command past its meta-block, is refused.

</details>

### Bodies held whole

Filters, scripts, body rules, retries and the cache need some bodies whole. Each has a limit of its own, and all of them
together have one more: a quarter of the heap. Set it with `--max-held-body-bytes`, `max_held_body_bytes` or
`withMaxHeldBodyBytes(long)`. `0` turns it off, with a [warning](#settings-that-weaken-a-protection).

Bytes count as they arrive, for as often as they are copied: twice as they come, three times what they come to decompressed.
One client has the share it has of the [connections](#client-connection-limits): a quarter, and without a login no more than
a third of what is free. One server that clients choose may have a quarter, or half while others leave it free. So neither a
server with enormous bodies nor clients that ask for them can use it up. Copies for a request mirror are in it too. A length that a client claims
counts for nothing: what has come does. The first 16 KB of each client connection always fit, so small bodies pass however
full it is.

A slow upload that a filter wants whole keeps what has come for as long as its timeouts allow. By default only the idle
timeout, 70 seconds, ends it, so a byte a minute is enough. Where strangers may send such bodies, set `request_timeout` or `max_stream_duration`.

What finds no room is refused at once, not kept waiting:

| Body | Without room |
|---|---|
| a request's, for a filter or to be decompressed | `413`, details `held_bodies_full` |
| a response's, the cache's or the proxy's own too | `502`, details `proxy_failure:held_bodies_full`. It does not pass a filter unread. |
| a response's, for the cache or for compression only | passed on, not cached or compressed |
| a request's, kept for a retry | sent on, not retried |
| a WebSocket message's or frame's, for a filter | the connection closes with 1009, also for a filter that takes [large frames](guides/websockets.md) unseen. A frame that is only watched goes on |
| a message's in a QUIC stream, for a filter | the stream is reset |
| the cache's, read from disk | the server is asked |
| a request's, for a mirror | the copy is dropped, the request goes on |

`http.<name>.held_body_bytes` shows what is held now, `held_body_overflow` counts what found no room.

### Client connection limits

Clients can hold connections and memory without a login. Both have a limit, which the proxy works out from its machine
unless you set it.

| Limit | Default | Flag and property | Bootstrap |
|---|---|---|---|
| Open connections | from the heap and the file descriptors, 50,000 at most | `--global-downstream-max-connections`, `global_downstream_max_connections` | `withGlobalDownstreamMaxConnections(int)` |
| Open connections of one client | [its share](#a-clients-share), a quarter of the first at most | `--max-connections-per-client`, `max_connections_per_client` | `withMaxConnectionsPerClient(int)` |
| Memory for connections | half the heap, a quarter of that for one client | follows the first two | |

With the JVM's default heap and the default limit on a request head, that comes to:

| Memory of the machine or container | Heap | Connections | of one client, at most | in all, if they are all HTTP/2 or HTTP/3 |
|---|---|---|---|---|
| 256 MB | 126 MB | 1,466 | 366 | 273 |
| 2 GB | 512 MB | 5,957 | 1,489 | 1,110 |
| 8 GB | 2 GB | 23,831 | 5,957 | 4,443 |
| 32 GB | 8 GB | 50,000 | 12,500 | 17,772 |

**The buffers of sockets are not in these limits.** The kernel holds them, and the memory limit of a container or a service
counts them. There, start it with [`--fit-memory-limit`](getting-started/docker.md#how-much-memory), or slow clients can get the proxy killed.

What one client may have in progress at once follows from its memory, with 100 requests on each HTTP/2 connection:

| Memory of the machine or container | `GET` requests | uploads | `GET` requests to servers over TLS |
|---|---|---|---|
| 256 MB | 1,100 | 720 | 420 |
| 2 GB | 4,600 | 2,900 | 1,700 |
| 8 GB | 18,500 | 11,800 | 6,900 |
| 32 GB | 73,900 | 47,300 | 27,500 |

**A load balancer that is not named is one client.** If yours sends more than that, [name it](#client-connection-limits).

A process that may open 65,536 files stops at 32,256 connections, one that may open 1,024 at 384. The proxy logs its figures
when it starts, and `/config_dump` has them under `limits`.

A connection over a limit is closed at once, before anything is read. Filters and access logs do not see it. The log has one
line in ten seconds while clients are refused, with the option that raises the limit.

- **One client** is an IPv4 address, or the `/64` of an IPv6 address. With a PROXY header it is the header's source.
- **Many users behind one address stop at its quarter.** Name such an address, a NAT gateway's say, in
  `--shared-client-addresses` (`shared_client_addresses`, `withSharedClientAddresses`). It then has no limit of its own.
  Nothing else changes for it: no header it sends is believed.
- **A load balancer looks like one client**, unless it sends a PROXY header. Only that gives each client behind it a share.
  Without one, name it in [`--trusted-proxies`](#who-the-client-is) if it writes `X-Forwarded-For`, or else in
  `--shared-client-addresses`.
- Clients on the machine itself and `--trusted-proxies` have no limit of their own by default. One you set counts them too.
- **A tunnel in a stream counts as a connection:** `CONNECT` and its extended forms over HTTP/2 and HTTP/3. Without a place it
  gets `503`. So does a connection that the transparent QUIC listener intercepts. Flows it relays have
  [limits of their own](guides/transparent-mode.md#transparent-quic).
- **Connections to servers count, too:** each takes one of the process's file descriptors. A client's connection covers one. More
  of them, for HTTP/2 and HTTP/3 requests at once to HTTP/1 servers, count for the client until they are closed. One that clients
  share counts for one that has a request on it. One client, or one user at several addresses, has a quarter of the descriptors:
  192 of 1,024, and 16,128 of 65,536. At its limit its idle connections to servers are closed first, within a tenth of a second,
  and with all in use anybody's: they are opened again when they are needed. A request that finds none gets `503` (`UO`,
  `client_server_connections`), and `http.<name>.downstream_rq_server_connection_overflow` counts it. Requests to an HTTP/2 or
  HTTP/3 server share a connection, and those to HTTP/3 servers one descriptor unless they present a browser's fingerprint. A
  connection over TLS counts as 24 KB of the client's memory besides.
- The proxy keeps a quarter of the descriptors, 1,024 at most, for itself: name lookups, health checks, mirrors, external
  authorization and files. Requests that had a connection, as for a retry, may take 256 of them at most, and an eighth beyond the
  client's share. A limit on connections that you set yourself may take all of them: raise the limit on open files with it.
- One server address takes some 28,000 connections at once on Linux, as many as there are local ports
  (`net.ipv4.ip_local_port_range`). Nothing here counts them.
- **`--global-downstream-max-connections 0` turns all of it off**, the memory limit and the default per client too. The proxy
  warns when it starts. Clients can then use up its memory.

#### A client's share

One client may hold a quarter of the places at most. On a proxy under attack that is not enough: four attackers would have
them all. So two more rules hold for the defaults, not for a limit per client that you set:

- **Before a login** a client may take another place only while it holds less than a third of the free ones. The first to
  take all it can gets a quarter, the next a quarter of the rest, and so on. Something is always left for the next.
- **After a login** that succeeded on one of its connections, the quarter alone counts, and for 10 minutes after its last
  connection. So strangers cannot press a company behind one address out of its places. A client certificate the listener
  asks for is a login, and so are a [token](guides/jwt.md) that counts and a user that a filter names. All addresses that one user logged in from have a quarter
  together, and only a stranger's share beyond that, unless another of their users has room.

Without a login on the proxy the first rule holds for everybody.

And with no place left, an idle connection makes room: of all connections of clients without a login, the one that did
nothing for longest, a second at least. A connection with a request in progress is not idle, one whose request was refused
is. `downstream_cx_evicted` counts them. The place is another's at once, a moment before the memory is free.

The memory is shared out in the same way. Whoever holds nothing gets one connection while there is room at all.

What these rules cannot do:

- **With every place taken, an address without a login gets one connection.** Its other connections are refused until a login
  succeeds on the first. So an office behind one address has a slow start during an attack.
- **Thousands of attacking addresses** keep replacing idle connections. New clients that ask at once get through. Someone
  who takes seconds to type a password may lose the connection meanwhile.
- **Without a login on the proxy** dozens of attacking addresses press a large office down to a small share. Name its
  address in `--shared-client-addresses`.
- Connections with a request or a tunnel in progress are not idle, whoever has them.

<details markdown>
<summary>Counters, clones, what holds a slot, and how memory is counted</summary>

- `listener.<address>.downstream_cx_overflow` and `downstream_cx_overflow_per_client` count what was closed.
  `downstream_cx_total` does not include it. `/ready` does not change: or any client could take a proxy out of its load
  balancer.
- **The memory is an account, not a measurement.** A connection counts as 44 KB, and as 236 KB once it speaks HTTP/2 or
  HTTP/3. That is what one was measured to hold at most, before a request was let in, with a head of up to 24 KB, the
  default limit. A higher limit on request heads lets no fewer clients in: what a head has beyond that counts as it comes,
  three times, as that often it is copied, and trailers count for as long as they are kept. So a site whose cookies or tokens
  come to more than 24 KB may get a `431` while the memory is short. Over HTTP/2 a field block that goes on past 64 KB
  ends the whole connection when there is no room, with the other requests on it. If a load balancer puts many users on one
  connection, keep the header limits below that. A lower limit makes a connection count for less.
- **An HTTP/2 or HTTP/3 request** counts as 12 KB and one and a half times its head, beyond the first 32 KB of a
  connection's. With a body, or once 4 KB of its response have gone out or wait to, it counts as 20 KB. A request without room is refused
  unprocessed (`REFUSED_STREAM`, `H3_REQUEST_REJECTED`), which clients may send again, and counts in
  `http.<name>.downstream_rq_memory_overflow`. One that has been passed on is never refused: without room its long response
  goes on and counts as before.
- **Bodies that pass through** hold no buffer while the proxy waits for more of them. A body in motion has 64 KB at a time,
  which count for the client. Without room it goes on with 4 KB at a time, more slowly.
- **The large receive window comes with the first request that is let in.** Until then an HTTP/2 client can send 64 KB ahead.
  Then it gets `http2_connection_window_size`, if half of the memory and of the client's share is free with it. Otherwise
  its uploads go on with 64 KB, more slowly over long distances.
- **What an HTTP/3 client has not acknowledged yet** is kept to be sent again: 64 KB, which the connection's place covers, and
  4 KB for each request, which its 20 KB cover. The more a client acknowledges, the more it is sent at a time, up to 10 MB. That counts for the
  client. One connection has at most an eighth of what is free beside it, so each has less the more there are. Downloads over long
  distances are slower then. What clients upload to HTTP/3 servers has an eighth of the memory besides, shared alike.
- **Bodies held whole** are not in this memory. They have [their own](#bodies-held-whole).
- **Behind a PROXY header**, a peer may hold half of all places with connections whose header has not come.
- **A limit set by hand** raises the memory to what that many HTTP/1 connections count as.
- **A relay's ports for agents** have places of their own, a quarter of the default limit, taken off the clients'. A limit you set
  holds for each. An address has a share there too, until its agents have shown their credentials. So users cannot lock agents out, nor agents the users.
  An agent on the users' port takes one of these places once it is let in; over HTTP/2 its connection stays a user's.
- **Near the limit** the launcher drops slow and idle clients sooner, from 80% on
  ([overload manager](guides/overload-manager.md)).
- An HTTP/3 client has its place from its first packet on. Nobody makes room for that packet, as its address may be forged: with no place free the client shows its address with a Retry, and room is made once its handshake is complete. One over its own share gets QUIC's `CONNECTION_REFUSED`, or no answer. A TCP client sees a close, or a reset if it had sent something.
- A connection holds its slot until it closes, with all its requests and streams, or its tunnel.
- Envoy has no default for `global_downstream_max_connections`, and no limit per client. There the memory is the overload
  manager's matter.
- `HttpProxyServer.clone()` shares the limits and counts, unless you give the clone its own. Which addresses many clients
  share is each one's own setting. Servers from separate
  bootstraps count separately.

</details>

### Name lookups

A DNS server that does not answer must not stop the proxy, whatever names clients ask for.

- A request waits for a name for 10 seconds at most, or until its `max_stream_duration` if that is sooner. Then it is
  answered `502` (`DF`).
- The system's lookup cannot be stopped, so it goes on. For 5 seconds more, requests for that name fail at once.
- Requests for one name share one lookup. 256 lookups run at once, and 4096 run or wait.
- 64 of the 256 are for names in the configuration: `--upstream-proxy`, a reverse proxy's servers, a mirror. No client can
  take them. Clients share the other 192. A name that a filter, a script or a chained proxy manager of your own returns counts
  for the client.
- One client runs 32 lookups at most, and fewer when few are free. Up to 512 run or wait. A request beyond that is answered
  `503` (`UO`) at once. One that waits longer than its 10 seconds is answered `502`.
- A client is the user that logged in, or else the address. An IPv6 client is a /64. One /56 runs 48 at most, and one /48
  runs 64: a home or a customer may have many /64s.
- Behind a load balancer, name it with [`--trusted-proxies`](#who-the-client-is). Its clients are one client otherwise.
- [`--shared-client-addresses`](#client-connection-limits) changes nothing here: it lifts the limits on connections. Those
  behind such an address who have not logged in are one client for lookups.

Some eleven clients that work together can use up the clients' lookups with names that do not answer. For that long, other
clients' requests for names not looked up yet fail. Requests to addresses go on, and those on open connections and for names
in the configuration. If your clients are not all known, ask for a [login](guides/authentication.md) and limit
[connections](#client-connection-limits).

The [`dns.*` stats](reference/stats.md) count all this. A `HostResolver` of your own is under the same limits, and is asked for
addresses too. Lookups for
[health checks](guides/reverse-proxy.md) and [`strict_dns` clusters](guides/reverse-proxy.md#find-servers-by-dns) have
their own.

## Trust settings

- **`--mitm-trust-all` (`SslContexts.trustAll()`) turns off certificate checks. Use it only for tests.** For a private CA,
  use `SslContexts.systemDefaultPlus(caCert)`. The default is the JDK's trust store, or the MITM manager's own context.
- **The interception CA can impersonate any site** to a client that trusts it. `--mitm` keeps its key in
  `microproxy-ca.p12`, which only the user who runs the proxy may be able to read: a file that others can read, or that is
  somebody else's, is [refused](guides/mitm.md#turn-it-on). The default password, `microproxy`, is public. Trust the
  certificate only on clients you control.
- **0-RTT can be replayed.** With `--http3-0rtt`, methods that are not safe to repeat get `425 Too Early`. A `GET` with side
  effects does not ([0-RTT](guides/http3.md#0-rtt-to-the-proxy)).
- **Server names prove nothing.** Retrying without SNI (`--tls-retry-without-sni`, on with LittleProxy compatibility) or
  sending another name (`proxyToServerTlsIdentity`) skips no check. The certificate must still match
  ([Server TLS failures](guides/mitm.md#server-tls-failures)).
- **DNS** is believed as it comes, unless you use [`--dnssec`](guides/dnssec.md), which never falls back to unvalidated
  answers.

<details markdown>
<summary>Fingerprinted TLS connections: what is checked and refused</summary>

A connection that imitates a browser offers the browser's cipher suites, but accepts only what its own policy allows.

- The chosen cipher, group, signature and certificate keys are checked, in full and resumed handshakes. CBC ciphers are
  disabled.
- Your `SSLParameters` cipher and algorithm constraints apply, and so do the JDK's disabled algorithms.
- Refused with an error: named groups or signature schemes on `SSLParameters`, endpoint identification other than HTTPS, and
  disabled-algorithm syntax that is not supported.
- With an algorithm constraint of your own on JDK 21, the hybrid ML-KEM group is refused when its key cannot be inspected.
- Sessions with delegated credentials or client certificates authenticate in full on each new TCP connection.
- AES-GCM keys carry at most 2^23 records each way. TLS 1.3 changes keys before that, and needs the server to do so too.
  TLS 1.2 connections must reconnect. A counter that runs out fails the connection.

The [timing review](security-timing-audit.md) lists the comparisons, advisories and the limits of the measurements.

</details>

## Sensitive data

- **Logged bodies are not redacted.** Header logs hide `Authorization`, `Cookie`, `Set-Cookie` and `Proxy-Authorization`.
  With `BODY`, whatever is in a body is written as it is ([Request logging](observability/request-logging.md)).
- **Logged URLs show the names in their query, not the values**: `/reset?token=██&page=██`. This holds for the access log in
  every format, `--log-http`, OpenTelemetry, and the headers that hold a URL, such as `Referer` and `Location`.
  `--log-query-values` shows the values, but for those you name with `redactQueryParams(...)`, and logs
  [a warning](#settings-that-weaken-a-protection). The path is always shown.
- **The proxy's own log lines leave out** a URL's user information and query. They name a request by its method and
  host, and lines about a replay, a mapping, a recording, a mirror's copy, the concurrency limit or the cache by its
  path too. Where the host itself might be part of a password (`http://a:b/c@d`, or a port and an `@` later in the URL),
  they write `***` for it.
- **OpenTelemetry spans show the `User-Agent`**, unless you
  [leave it out](observability/opentelemetry.md#keep-secrets-out).
- **Hiding data in responses needs the whole body.** In a script, return `True` from `buffer_response`: a body too large to
  hold is then [refused with a `502`](guides/scripting.md#hiding-data-in-responses). Take `Range` away from requests, so that
  nothing is split across two parts. Body rules (`--modify-body`,
  `RewriteRules`) and scripts without that hook let one over 10 MiB pass as it is.
- **HAR and WARC files are complete**, passwords and cookies included ([HAR](guides/addons.md#har-files),
  [WARC](guides/warc.md)).
- **Other users of the machine can read your command line** (`ps`). Use the options that take a file:
  `--admin-token-file`, `--mitm-ca-password-file`, `--listener-keystore-password-file`, `--tunnel-token-file`,
  `--tunnel-client-key-password-file` and `--script-var-file`. For the password of a chained proxy, use `--env-proxy` or
  `upstream_proxy` in a [properties file](reference/properties.md).
- **Tracing headers** go on to servers. `--strip-tracing-headers` [removes
  them](guides/forward-proxy.md#removing-tracing-headers), and `--otel-ignore-incoming` ignores those of
  [clients](observability/opentelemetry.md#propagation).

## What is logged

Every refusal is one line, from the logger `org.microproxy.impl.DecisionLog`:

```text
policy decision=denied kind=destination reason=loopback client=203.0.113.9:51234 user=alice host=127.0.0.1 upstream=127.0.0.1:8080
policy decision=denied kind=destination reason=connect_port client=203.0.113.9:51240 host=example.com port=8080
policy decision=denied kind=credential reason=credential_upstream client=203.0.113.9:51244 user=alice host=db.example upstream=198.51.100.7:5432
policy decision=denied kind=auth reason=rejected client=203.0.113.9:51250 host=example.com port=443
policy decision=denied kind=host reason=mitm client=203.0.113.9:51260 host=other.example reaches=origin.example:443 action=421
policy decision=allowed kind=destination reason=allowed_by_cidr client=10.1.2.3:51270 host=db.internal upstream=10.20.0.5:5432
```

| Key | Value |
|---|---|
| `decision` | `denied`, at INFO. `allowed`, at DEBUG. |
| `kind` | what was judged: `destination`, `credential`, `auth`, `host`, `loop`, `trace` or [`group`](guides/groups.md#see-who-was-refused) |
| `reason` | why. The [counters](reference/stats.md) use the same names. |
| `client` | the [client's address](#who-the-client-is), and `direct` if the TCP peer is another |
| `user` | who it authenticated as |
| `group` | the [group](guides/groups.md) whose request it is, if there is one |
| `host` | the server as the client named it, without path or query |
| `upstream` | the address that was judged |

**At most ten refusals a second are written for each kind.** The next line says how many were left out, and the counters
have them all. For what was let through, use the [access log](observability/access-logs.md).

<details markdown>
<summary>Reasons, special lines and the access log's fields</summary>

- Counters: `destination.denied.<reason>`, `auth.failures.<reason>` (`missing`, `rejected`, and a relay's `access_denied`),
  `host.mismatch.<where>`.
- `kind=loop` has the reasons `via` (`508`), `origin_form` (the client takes the proxy for a server) and
  `invalid_max_forwards` (`400`). `kind=trace` has `not_allowed` (`405`). Those for `via`, `Max-Forwards` and `TRACE` also
  have `method=`.
- After a burst: `policy decision=suppressed kind=destination count=15 window=1s`.
- `allowed_by_exchange` is at INFO and never left out.
- `port` is added when no address was resolved. A value is cut at 200 characters.
- `upstream` shows a refused name's address, which the client is never told.
- In the access log: `%UPSTREAM_REMOTE_ADDRESS%` (`%UPSTREAM_HOST%` in Envoy's format, `-` if refused before connecting),
  `%DOWNSTREAM_REMOTE_ADDRESS%` and `%MP_USER%`.

</details>

## How far the assurance goes

The custom TLS and QUIC code has regression tests and formal models of limited scope. These are not an end-to-end security
proof, nor an independent audit by cryptography experts. AES, HMAC and other listed primitives come from trusted JDK
providers. ML-KEM and SHAKE include handwritten code.

[Security assurance](formal-security.md) has the exact claims, the trusted parts and the work that remains. That MicroProxy
interoperates with others shows compatibility. It does not replace security analysis.
