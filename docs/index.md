---
hide: [navigation, toc]
---
<div class="mp-home" markdown>

# See, change and route HTTP traffic from Java

A Java 21 proxy for HTTP/1, HTTP/2, HTTP/3 and SOCKS that can look inside TLS. It replaces LittleProxy, without Netty.

<div class="mp-wire">
<div class="mp-wire-row">
<div class="mp-side mp-from">
<h3>Clients connect</h3>
<label class="mp-opt"><input type="checkbox" checked value="--port 8080"> on port 8080</label>
<label class="mp-opt"><input type="checkbox" data-n="server" value="--server"> from other machines too</label>
<label class="mp-opt"><input type="checkbox" data-n="socks" value="--socks"> with SOCKS as well as HTTP</label>
<label class="mp-opt"><input type="checkbox" data-n="auth" value="--proxy-auth-file users.txt"> with a password</label>
</div>
<div class="mp-mid">
<h3>MicroProxy</h3>
<label class="mp-opt"><input type="checkbox" data-n="mitm" checked value="--mitm"> opens HTTPS</label>
<label class="mp-opt"><input type="checkbox" value="--log-http headers"> prints each message</label>
<label class="mp-opt"><input type="checkbox" value="--save-har flows.har"> records to a HAR file</label>
<label class="mp-opt"><input type="checkbox" value="--cache-memory 256"> caches responses</label>
<label class="mp-opt"><input type="checkbox" value="--admin-port 9901"> shows its stats</label>
</div>
<div class="mp-side mp-to">
<h3>Requests go</h3>
<label class="mp-opt"><input type="radio" name="to" checked value=""> to any public server</label>
<label class="mp-opt"><input type="radio" name="to" value="--upstream-proxy http://proxy.example:3128"> through another proxy</label>
<label class="mp-opt"><input type="radio" name="to" data-n="reverse" value="--mode reverse:https://example.com"> to one server of yours</label>
</div>
</div>
<div class="mp-out"><pre>java -jar microproxy.jar --port 8080 --mitm</pre></div>
<div class="mp-try"></div>
</div>

## Start here

<div class="mp-cols" markdown>

- [Install it](getting-started/install.md) and [run it](getting-started/quick-start.md)
- [Run it in a container](getting-started/docker.md)
- [Change traffic in Java](getting-started/first-filter.md)
- [Change it with a script](getting-started/first-script.md)
- [Move from LittleProxy](migrating-from-littleproxy.md)
- [Put it in front of your servers](guides/reverse-proxy.md)
- [Run it safely in production](security.md)

</div>

<a id="features"></a>

## What it does

<div class="mp-explorer-source" markdown data-search="Search features, such as gRPC or rate limit">

### Protocols

| Feature | What you get | Turn it on |
|---|---|---|
| [HTTP/1.1](guides/forward-proxy.md) | Keep-alive, pipelining, chunked bodies and trailers, on both sides. | always on |
| [HTTP/2 to clients](guides/http2.md) | Each stream is a request of its own, with the same filters and logs. Protected against floods. | on by default, with the `http2-codec` jar |
| [HTTP/2 to servers](guides/http2.md#http2-to-servers) | Requests share connections. Trailers and two-way streaming work, so gRPC does. | on by default, with the `http2-codec` jar |
| [HTTP/3](guides/http3.md) | HTTP/3 to clients and servers, over MicroProxy's own QUIC. Falls back to TCP. | `--http3`, `--http3-upstream` |
| [WebSockets](guides/websockets.md) | Read and change frames or whole messages, both ways, compressed ones too. | always on |
| [SOCKS](guides/socks.md) | SOCKS5, SOCKS4 and 4a clients, treated as `CONNECT` clients are. | `--socks`, `--mode socks5` |
| [CONNECT-UDP](guides/masque.md) | UDP through the proxy (MASQUE), over HTTP/1.1, HTTP/2 and HTTP/3. | `--masque` |
| [PROXY protocol](guides/forward-proxy.md#proxy-protocol) | Accept v1 and v2 from a load balancer, send v1 to the server. | see the guide |

### Ways to run it

| Feature | What you get | Turn it on |
|---|---|---|
| [Forward proxy](guides/forward-proxy.md) | Clients name the proxy in their settings. | the default |
| [Reverse proxy](guides/reverse-proxy.md) | One server, or groups of them with routes, load balancing, rewrites and redirects. | `--mode reverse:https://host` |
| [Transparent proxy](guides/transparent-mode.md) | Traffic a firewall redirects, routed by the name in the TLS handshake. | `--mode transparent` |
| [Reverse tunnels](guides/reverse-tunnels.md) | Serve a machine that accepts no inbound connections: an agent there dials out to a relay. | `--mode relay`, `--mode agent:<uri>` |
| [Chained proxies](guides/chained-proxies.md) | Go through other HTTP, HTTPS or SOCKS proxies, with failover. | `--upstream-proxy <url>` |

### See and change traffic

| Feature | What you get | Turn it on |
|---|---|---|
| [Open HTTPS (MITM)](guides/mitm.md) | Certificates made per host, and rules for what to leave alone. | `--mitm` |
| [Filters](guides/filters.md) | Java hooks on requests and responses, streamed or whole. LittleProxy's API. | in Java |
| [Scripts](guides/scripting.md) | The same in Starlark, sandboxed, reloaded when the file changes. | `--script <file.star>` |
| [Failing hooks](guides/filters.md#when-a-hook-fails) | A filter, interceptor or script that fails lets nothing pass. | on; `--hook-failure-mode-allow` turns it off |
| [Ready-made rules](guides/addons.md) | Serve local files, redirect, edit bodies and headers, block. mitmproxy's syntax. | `--map-local`, `--modify-body`, `--block-list` |
| [Record and replay](guides/addons.md#har-files) | Save traffic as HAR, answer from it later. | `--save-har <file>`, `--server-replay` |
| [WARC archives](guides/warc.md) | Archive traffic for web archive tools, and read it back. | see the guide |
| [Body rewriting](guides/rewriting-bodies.md) | Decode, edit and encode compressed bodies with the right charset. | in Java |
| [Readable bodies](guides/content-views.md) | Show protobuf (without its schema), gRPC, msgpack, GraphQL and more. | `--log-http-view <name>` |
| [Mirroring](guides/mirroring.md) | Copy a share of requests to a second server, never slowing the first. | `--mirror` |
| [TCP hooks](guides/tcp-hooks.md) | See and change the bytes of tunnels that carry no HTTP. | in Java |

### Keep it running

| Feature | What you get | Turn it on |
|---|---|---|
| [Circuit breakers, retries, ejection](guides/upstream-resilience.md) | Envoy's rules for servers that fail. | see the guide |
| [Every address of a name](guides/upstream-resilience.md#names-with-several-addresses) | A dead address or a broken IPv6 network does not fail the request. | on by default |
| [Rate limits](guides/rate-limiting.md) | Requests per client, host, user, header or your own key. | see the guide |
| [Concurrency limits](guides/concurrency-limiting.md) | Requests in progress per key, with a bounded queue. | see the guide |
| [Overload manager](guides/overload-manager.md) | Sheds load before the heap or the connections run out. | see the guide |
| [Fault injection](guides/fault-injection.md) | Delay or fail a share of requests, to test your clients. | see the guide |
| [Cache](guides/caching.md) | A shared HTTP cache, in memory or on disk, that can work offline. | `--cache-dir`, `--cache-memory` |
| [Compression](guides/compression.md) | Compress text responses with Brotli, gzip, deflate or zstd. | `--compress-responses` |
| [Request decompression](guides/request-decompression.md) | Give servers plain bodies, and refuse decompression bombs. | `--decompress-requests` |

### Watch it

| Feature | What you get | Turn it on |
|---|---|---|
| [Access logs](observability/access-logs.md) | One line per request, in Envoy's format or JSON. | `--access-log <path>` |
| [Metrics](observability/metrics.md) | Envoy's names, for Prometheus, statsd or JSON. | `--metrics` |
| [Admin interface](observability/admin.md) | Stats, health, settings and draining, on a port of its own. | `--admin-port <port>` |
| [OpenTelemetry](observability/opentelemetry.md) | Traces, metrics and logs over OTLP. | `--otel` |
| [Message logging](observability/request-logging.md) | Whole requests and responses, secrets removed. | `--log-http <level>` |
| [Activity tracking](observability/activity-tracking.md) | Java callbacks for every connection, request and byte. | in Java |

### Keep it safe

| Feature | What you get | Turn it on |
|---|---|---|
| [Safe by default](security.md) | Internal addresses are out of reach, and ambiguous requests are refused. | always on |
| [Passwords and tokens](guides/authentication.md) | Basic, bearer tokens or your own scheme. | `--proxy-auth-file <file>` |
| [JSON Web Tokens](guides/jwt.md) | A reverse proxy's routes ask for tokens of your issuers. | `--jwt-provider` and `jwt:<name>` on a route |
| [Groups](guides/groups.md) | Several groups on one proxy that must not see each other. Not available yet. | `groups` in the [`--config`](reference/properties.md) file |
| [External authorization](guides/external-authorization.md) | Ask your own HTTP or gRPC service about each request. | see the guide |
| [Listener certificates](guides/forward-proxy.md#tls-listener) | PEM files chosen by server name, renewed without a restart, and client certificates. | `--listener-cert`, `--listener-client-ca` |
| [DNSSEC](guides/dnssec.md) | Check that DNS answers are genuine. | `--dnssec` |
| [Verified cryptography](formal-security.md) | HKDF, SHAKE and ML-KEM generated from proofs of what they compute. The page says what is not proven. | with the `quic` jar |

</div>

## Why it is built this way

- **One virtual thread per connection.** The code reads top to bottom, and a slow reader slows its sender by itself
  ([Architecture](architecture.md)).
- **No required dependencies.** The core needs only a JDK. The rest are jars you
  [add when you need them](getting-started/install.md#modules-and-artifacts).
- **Names you may know.** Filters follow LittleProxy; logs, stats and limits follow Envoy; rules and replay follow mitmproxy.

See how it [compares with other proxies](project/performance.md). For tools: [`llms.txt`](https://mahmoudimus.github.io/MicroProxy/llms.txt)
and the [whole site as one file](https://mahmoudimus.github.io/MicroProxy/llms-full.txt).

</div>
