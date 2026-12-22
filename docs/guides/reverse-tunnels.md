# Reverse tunnels

Serve a backend that accepts no inbound connections through a public MicroProxy relay: an agent
next to the backend dials out to the relay, and the relay sends user requests back down that
connection as HTTP/2 streams. The relay and the agent are two modes of the same MicroProxy binary.
The idea comes from [google/inverting-proxy](https://github.com/google/inverting-proxy), carried on
a reversed HTTP/2 connection instead of HTTP polling. Use this page to run a relay and its agents;
serving a backend that MicroProxy can reach directly is described in
[Reverse proxy](reverse-proxy.md).

**Status:** Phases 1 through 4 (tunnel core, routing, multi-agent draining, authentication, user
identity, per-backend access, observability, and TCP) are built on `main` (delivered under
[issue #94](https://github.com/mahmoudimus/MicroProxy/issues/94)), and so is Phase 6
(inverting-proxy compatibility). Phase 5 (QUIC transport) was measured and is not planned. See
[Status by phase](#status-by-phase).

## Protocol

An agent opens a tunnel on one connection that it dials, in four steps:

1. **Dial.** The agent opens TLS to the relay, offering ALPN `http/1.1`: to the relay's tunnel
    port, or to a user TLS listener when the relay takes agents there.

2. **Upgrade.** It sends one HTTP/1.1 request:

    ```http
    GET /.well-known/microproxy-tunnel HTTP/1.1
    Host: relay.example.com
    Connection: Upgrade
    Upgrade: microproxy-tunnel/1
    Authorization: Bearer <token>
    MicroProxy-Backend: notebooks
    ```

    The path is `/.well-known/microproxy-tunnel` unless the relay is configured with another.
    `MicroProxy-Backend` names exactly one backend: lowercase letters, digits and `-`, starting
    with a letter or a digit, at most 63 characters. The credential is a bearer token for that
    backend, a TLS client certificate that names it, or whatever the relay's `TunnelAuthenticator`
    accepts.

    An agent may also send `MicroProxy-Agent-Instance: <id>`, once, to name its instance: 1 to 64
    token characters (RFC 9110: letters, digits and ``!#$%&'*+-.^_`|~``). A relay that balances the
    backend by hash keeps the instance's requests on it across its reconnects (see
    [Affinity](#affinity)); other relays ignore it. A second field, or an invalid value, is a
    `400`.

    After the request head the agent sends nothing more until it has read the relay's answer. A
    relay that takes agents on its user TLS listener has already read the head with that
    listener's HTTP/1.1 parser, so it refuses an upgrade with any byte after the head.

3. **Accept.** The relay checks that the credential is valid for the backend named, and answers:

    ```http
    HTTP/1.1 101 Switching Protocols
    Connection: Upgrade
    Upgrade: microproxy-tunnel/1
    ```

    Any other answer is a refusal, after which the relay closes the connection. An agent treats
    every status other than `101` as a refusal, including statuses not listed here. A refusal
    never echoes what the agent sent. The relay refuses with:

    | Status | When |
    |---|---|
    | `400` | The request is malformed; on a user listener, also when a byte follows its head. |
    | `401` | The credential is missing or wrong. |
    | `403` | The credential belongs to another backend. |
    | `404` | The request names another path. On a user listener, also a request at the tunnel path that does not upgrade to `microproxy-tunnel/1`; neither is ever routed to a backend. |
    | `405` | The method is not `GET`. |
    | `426` | On the tunnel port, the request does not carry `Upgrade: microproxy-tunnel/1` and `Connection: Upgrade`; on a user listener, it carries the `Upgrade` without `Connection: Upgrade`. |
    | `429` | The address has made too many upgrade attempts. |
    | `431` | The request head is longer than the relay accepts. |
    | `503` | The relay cannot take a tunnel at the moment: it is stopping, or the backend or the agent has as many tunnels as the relay allows ([limits](#relay)). |

4. **Swap roles.** On the same connection, after the `101`, the relay is the HTTP/2 client and
    the agent is the HTTP/2 server. The relay sends the connection preface and opens one stream
    per user request; the agent answers each stream from its backend. The relay's HTTP/2 bytes
    may follow the `101` in the same packet, so the agent reads the `101` one byte at a time up to
    its empty line and hands the next byte to its HTTP/2 codec. The agent sends its own HTTP/2
    `SETTINGS` only after that.

The agent's HTTP/2 settings govern the tunnel: `SETTINGS_MAX_CONCURRENT_STREAMS` bounds how many
requests the relay may send it at once, and `SETTINGS_ENABLE_CONNECT_PROTOCOL` lets WebSockets
cross as RFC 8441 extended `CONNECT` streams. Request and response bodies stream both ways under
HTTP/2 flow control, and trailers, and so gRPC, cross unchanged.

### Over HTTP/2

An agent with `AgentOptions.Builder.http2(true)` (`--tunnel-http2`, off by default) offers ALPN
`h2` before `http/1.1`. If the relay chooses `h2`, the tunnel runs in one stream of that
connection, for paths that let only HTTP/2 through. Steps 2 to 4 are then:

- **Ask.** The agent waits for the relay's `SETTINGS`, which must have
  `SETTINGS_ENABLE_CONNECT_PROTOCOL` 1, and sends an extended `CONNECT` (RFC 8441) without ending
  the stream:

    ```text
    :method: CONNECT
    :protocol: microproxy-tunnel
    :scheme: https
    :authority: relay.example.com
    :path: /.well-known/microproxy-tunnel
    microproxy-tunnel-version: 1
    authorization: Bearer <token>
    microproxy-backend: notebooks
    ```

    `microproxy-agent-instance` may follow, as above. A missing `microproxy-tunnel-version`, or
    any other than `1`, is a `400`.

- **Accept.** The relay answers `:status 200` and leaves the stream open. A refusal has the status
  of the table above and ends the stream; `405` and `426` do not occur, and `400` also stands for
  a body, or for `DATA` (even empty) or an end of the stream before the answer. A request over the
  relay's limits on headers is a `431`. The connection stays open after a refusal.

- **Swap roles.** The stream's DATA is what the connection carries after a `101`: HTTP/2 with the
  roles swapped. The end of the stream, or its reset, ends the tunnel.

A relay needs no setting to take such agents: its tunnel port offers `h2`, and so does its user TLS
listener unless HTTP/2 is off. If the relay chooses `http/1.1`, the agent sends the upgrade
instead and logs that once per relay. If it chooses `h2` without the setting, the dial fails, and
the log line names the setting: something between the agent and the relay ends the TLS, or the
relay is too old. While the relay's `SETTINGS` allow no stream (`MAX_CONCURRENT_STREAMS` 0), the
agent waits for others. The TLS handshake timeout bounds all of that and the wait for the answer
together, and the log line says what the agent was waiting for.

Why an HTTP/1.1 upgrade by default:

- It passes through load balancers and corporate proxies that pass WebSockets.
- The relay authenticates the agent before any HTTP/2 starts.
- An agent that can reach the relay only through an outbound proxy can tunnel to it with
  `CONNECT`.

Compared with inverting-proxy's polling (`agent/pending`, `agent/request`, `agent/response`), a
request costs one stream instead of three HTTP round trips and a poll cycle, bodies are streamed
instead of serialized inside other messages, and WebSockets need no polling shim or injected
JavaScript.

## Relay

A relay is a MicroProxy started with `withRelay(RelayOptions)`. Agents connect on a port of
their own, the tunnel port, on the user TLS listener (see [Agents on the user
listener](#agents-on-the-user-listener)), or both, and the relay sends its users' requests down
their tunnels (see [User requests](#user-requests)). `start()` refuses a relay with neither a
tunnel port nor `sameListener` with `UnsupportedOperationException`.

```java
CertificateAuthority ca = CertificateAuthority.generate("relay-ca"); // or your own certificate
MicroProxy.bootstrap()
        .withPort(8080)
        .withRelay(RelayOptions.builder()
                .tunnelPort(8443)                       // 0 for any free port
                .tls(() -> ca.serverContext("relay.example.com"))
                .authenticator(TunnelTokens.fromFile(Path.of("tunnel-tokens")))
                .defaultBackend("notebooks")            // where user requests go
                .build())
        .start();
```

The tunnel port listens on the same address as the proxy's listener. On each connection the
relay:

1. **Runs the TLS handshake** with `RelayOptions.tls`, or with the listener's
    `withSslContextSource` when the options give none. The relay takes credentials only inside
    TLS: without either it does not start, unless `allowPlaintextForTests` is set.

2. **Reads the upgrade request** (see [Protocol](#protocol)) at `RelayOptions.tunnelPath`. On an
    `h2` connection each stream is one, and anything else is refused; a connection that has no
    tunnel for the request head timeout is closed.

3. **Asks the `TunnelAuthenticator`.** `TunnelTokens` accepts a bearer token listed for the
    backend the request names. It refuses with `401` when the authenticator returns nothing or
    fails. It refuses with `403` when the authenticator vouches for an agent of another backend.

4. **Answers `101`** and takes the connection over as the HTTP/2 client. It sends the preface,
    reads the agent's `SETTINGS`, then lists the tunnel under its backend.

Unauthenticated connections are bounded in two ways:

- **Request head timeout.** Everything before the `101` must finish within the request head
  timeout, TLS handshake included (`withRequestHeadTimeout`, 30 seconds by default). The relay
  closes a connection that says nothing, or sends its head a byte at a time, when the timeout
  ends.
- **Attempts per address.** An address may fail `maxUpgradeAttemptsPerAddress` upgrades in a
  minute (default 10). Refusals, malformed requests, timeouts and failed TLS handshakes all count.
  An upgrade counts from the moment the relay asks the authenticator, so concurrent attempts
  cannot ask more often than the limit. After that, the relay answers that address `429` until
  the minute is over, without asking the authenticator. Upgrades that succeed do not count, so
  many agents behind one NAT are not blocked by each other's tunnels.
- **Upgrades in progress per address.** An address may also have at most
  `maxUpgradeAttemptsPerAddress` upgrades in progress at once. The relay closes a connection
  beyond that as it accepts it, before the TLS handshake, and does not count it. Agents that
  dial more tunnels at once from one address retry after their backoff. An `h2` connection is an
  upgrade in progress whenever it has no tunnel, whatever its streams asked; streams that ask at
  the same time count one each. When its last tunnel ends it counts again, or is closed if its
  address has none left.
- **IPv6.** An IPv6 address counts for its `/64`, which one host usually has to itself, so a
  host cannot get a new limit from each of its addresses. The relay tracks up to 16,384 addresses
  at a time; past that, it forgets the one it has tracked longest.
- **Tunnels per backend and per agent.** A relay can limit the tunnels a backend has at once
  (`RelayOptions.Builder.maxTunnelsPerBackend`, or `backend(name).maxTunnels(n)` for one backend;
  `--tunnel-max-tunnels [<backend>=]<n>`, property `tunnel_max_tunnels`), and those of one agent
  identity over all its backends (`maxTunnelsPerAgent`, `--tunnel-max-tunnels-per-agent`, property
  `tunnel_max_tunnels_per_agent`). Each limit is from 1 to 16384. Unset, a backend with
  [hash policies](#affinity) may have 1024 tunnels, which bounds its ring, and any other backend
  and any agent identity any number.
  - The per-agent limit is per credential, the identity the authenticator gives: agents that share
    a token are one identity and share the limit, and a certificate that names several backends
    has one allowance over all of them.
  - A tunnel counts from its upgrade being accepted until it closes: one that sent `GOAWAY` counts
    while its streams finish.
  - The relay refuses an upgrade beyond either limit with `503`, after authenticating it and
    before the `101`, and counts it in `cx_overflow`. The upgrade does not count as a failed
    attempt; the agent retries after its backoff.

Each tunnel serves only the backend it was opened for, so an agent never sees another backend's
requests. A backend may have several agents, and each new stream goes to the tunnel with the
fewest open streams that still has room under the agent's `SETTINGS_MAX_CONCURRENT_STREAMS`.

Tunnels are not closed for being idle. The relay sends an HTTP/2 `PING` once `keepaliveInterval`
has passed since the last one was answered (default 20 seconds). This keeps NATs and load
balancers from dropping the connection. When a `PING` goes unanswered for `pingAckTimeout`
(default 10 seconds), the relay closes the tunnel, and the backend's new requests go to its other
agents. A MicroProxy agent counts `PING`s against its HTTP/2 flood limit (`Http2Options.maxPings`,
100 per 10 seconds by default), so keep the interval well above 100 ms.

When the proxy drains, or the admin's `/drain_listeners` stops its listeners, the tunnel port
closes and new agents are refused. When the proxy stops, open tunnels are closed once the drain
time is over. Tunnels on HTTP/2 streams are closed before the connections under them, each with its
`GOAWAY`, all within 500 ms.

### Agents on the user listener

With `RelayOptions.Builder.sameListener(true)` (`--tunnel-same-listener`, `tunnel_same_listener`),
agents may also upgrade on the proxy's user listener, at the tunnel path; the tunnel port is then
optional. Agents dial the users' port, such as `agent:https://relay.example.com`.

```java
MicroProxy.bootstrap()
        .withPort(443)
        .withSslContextSource(new KeyStoreSslContextSource(Path.of("relay.p12"), password))
        .withRelay(RelayOptions.builder()
                .sameListener(true)                     // no tunnel port needed
                .authenticator(TunnelTokens.fromFile(Path.of("tunnel-tokens")))
                .defaultBackend("notebooks")
                .build())
        .start();
```

- **How an upgrade is told apart.** The listener's HTTP/1.1 parser reads each request head. A
  request with `Upgrade: microproxy-tunnel/1`, at any path and with any method, is an agent's: it
  goes straight to the tunnels, before tracing, activity trackers, the proxy authenticator,
  filters, scripts and routing, so none of them sees the agent's token. It is answered as on the
  tunnel port (see [Protocol](#protocol)): a `GET` for exactly the tunnel path with `Connection:
  Upgrade` goes to the `TunnelAuthenticator`; one at another path, such as an agent configured
  without the relay's custom `--tunnel-path`, is refused `404` and never forwarded with its token.
  A byte after its head gets `400`.
- **Same limits.** These upgrades count towards `maxUpgradeAttemptsPerAddress` as the tunnel
  port's do, in the same table. The request head timeout of the listener bounds the head, and the
  same timeout again bounds the authenticator.
- **The path is no user's.** Any other request (no `Upgrade: microproxy-tunnel/1`) whose path,
  normalized as routing normalizes it, is the tunnel path, with any method, a query, or over HTTP/2 or HTTP/3, is answered `404`
  (flag `NR`, details `tunnel_path`) before the proxy authenticator and the filters. It never
  reaches a backend. Paths below it (`/.well-known/microproxy-tunnel/x`) are users' paths as any
  other.
- **TLS.** Agents send their tokens inside the listener's TLS (`withSslContextSource`). Starting
  fails without it, even with a tunnel port of its own TLS (`RelayOptions.tls`), unless
  `allowPlaintextForTests` is set; it also fails with an h2c-only listener, even with a tunnel
  port.
- **No client certificates.** `agentTrust` applies to the tunnel port only. A client certificate
  the user listener asks for (`withAuthenticateSslClients`) is verified against the users' trust,
  not `agentTrust`, so it is never an agent's credential: the authenticator sees the listener's TLS
  session without a peer certificate, and a `CertificateTunnelAuthenticator` refuses (`401`)
  every agent there. Agents on the user listener authenticate with a token or whatever else in
  their request the authenticator accepts.
- **Connection limits.** Until its head is read, an agent's connection is a user's: the
  listener admits it under the [client connection limits](../security.md#client-connection-limits) and the
  [overload manager](overload-manager.md)'s connection actions, as any connection, and may refuse
  it. Once upgraded, the tunnel is the relay's, as on a tunnel port: it gives back its slot under
  `global_downstream_max_connections` and `max_connections_per_client`, and the lifetime limits
  and overload actions for users' connections no longer apply to it. Give agents a tunnel port of
  their own when the user listener runs near its limits.
- **Draining.** While the relay drains, or once `/drain_listeners` stopped its listeners, an
  upgrade on the user listener (on a connection still open) is refused `503`.
- **Over HTTP/2.** An extended `CONNECT` with `:protocol` `microproxy-tunnel` (see [Over
  HTTP/2](#over-http2)) is an agent's too, at any path: none of the above sees it, nor does the frame
  interceptor see any frame of its stream. Activity trackers count the tunnel's bytes as the
  connection's, not as a stream's. A request over the limits on headers is an agent's as well, with
  no access record. Any other `:protocol` is a user's, as before. Each such stream counts
  as an upgrade of its address, in progress or failed; a connection on which
  `maxUpgradeAttemptsPerAddress` were refused gets `GOAWAY` and closes when its open streams end.
  The connection may carry several tunnels and users' requests as well:
    - It stays a user's connection for the connection limits.
    - When its lifetime ends (`withMaxConnectionDuration`, a drain) it gets `GOAWAY`, and
      `withDrainTimeout` cuts users' requests on it, but not its tunnels. It closes when the last
      tunnel ends.
    - A tunnel's stream gets the connection's receive window (`Http2Options.connectionWindowSize`)
      once the agent is accepted, and the connection as much more, so a tunnel that stalls leaves
      the other streams their window. That holds for 16 tunnels per connection; more run with the
      window of any stream. A relay so holds at most one such window of unread bytes per tunnel.

### User requests

Users reach the relay on its listeners as configured: HTTP/1.1, HTTP/2, TLS, and HTTP/3 next to a
TLS listener (`withSslContextSource`, `withHttp3`). The relay serves them as a
[reverse proxy](reverse-proxy.md) serves its clients, with the agent in place of the upstream:

- **Routing.** Each request goes to the backend its host, path prefix or a header picks, or to
  `RelayOptions.defaultBackend`; without one, a request no route matches is answered `502` (`NR`).
  See [Routing](#routing).
- **Origin-form, `Host` kept.** A request reaches the agent in origin-form with the user's `Host`
  (the HTTP/2 `:authority`). A request without one (HTTP/1.0, or HTTP/2 or HTTP/3 without
  `:authority`) gets the backend's name, such as `notebooks`. An absolute-form request (`GET http://other.example/ HTTP/1.1`) goes
  down the tunnel too; the relay never connects to the host it names.
- **No proxy features.** The relay intercepts nothing: a `CONNECT` goes down a tunnel to a TCP
  port its agent allows (see [TCP](#tcp)), and it serves no CONNECT-UDP. `withManInTheMiddle`
  and `withConnectUdp` have no effect on a relay, which logs a warning when they are set. Filters, scripts, authentication and the other user-side limits apply
  as on a reverse proxy.
- **Balancing.** Each request takes a stream on the backend's agent with the fewest open streams
  that has room under its `SETTINGS_MAX_CONCURRENT_STREAMS`.

When a request cannot be sent:

| Case | Answer |
|---|---|
| A route named a backend the relay does not know (see [Routing](#routing)). | `404`, flag `NR`, details `proxy_failure:unknown_backend`. |
| The path's route depends on an escaped slash or backslash. | `400`, flag `DPE`. |
| The backend has no agent connected. | `503`, flag `UH`, details `proxy_failure:no_tunnel_agent`. |
| Every agent is at its `SETTINGS_MAX_CONCURRENT_STREAMS`. | The request waits for a stream up to the connect timeout (`withConnectTimeout`, at least one second). It is then answered `503`, flag `UO`, if none came. |
| An agent refuses the stream (`REFUSED_STREAM`), or sends `GOAWAY` below it. | The agent did not process it, so the relay sends it again once, on another agent when there is one. A request body goes again too: the relay keeps up to 64 KiB of it. A request whose body is past 64 KiB by then is answered `502`, as is a streaming request whose user is still sending its body, which the relay does not wait for. |
| The tunnel drops while the request is in flight. | `502` (before the response began), or the user's connection is reset (after). The request is not sent again, since the agent may have processed it. |
| A WebSocket for an agent that does not announce `SETTINGS_ENABLE_CONNECT_PROTOCOL`. | `502`. |

### Limits and upstream resilience

A relay applies the proxy's limits to its users as any listener does: the
[overload manager](overload-manager.md), the downstream connection limits, the request head and
header limits, [path normalization](reverse-proxy.md#path-normalization), and filters such as
[rate limiting](rate-limiting.md) and [external authorization](external-authorization.md). The
tunnel port is not a user listener: agents connecting on it are bounded by the relay's own
per-address limit on upgrade attempts, not by the downstream connection limits or the overload
manager's connection actions. Activity trackers and the frame interceptor are told nothing of its
connections.

Each backend is an upstream of its own, named `tunnel:<backend>`, for the
[upstream resilience](upstream-resilience.md) features:

- **Circuit breakers.** A request waiting for a stream counts against the backend's
  `max_pending_requests`, and a request in progress against its `max_requests`. Over either, the
  request is answered `503`, flag `UO`, at once. A [`CONNECT` through the tunnel](#tcp) counts
  the same way, and holds its `max_requests` slot for as long as its tunnel is open. Every backend
  takes the `default` thresholds: a `circuit_breakers` entry names a `host:port`, which a backend
  is not. `max_connections` does not apply, since the relay makes no connections to a backend.
- **Retry policy.** A request the policy retries goes again on a new stream, on whichever agent
  has the fewest open streams then, after the policy's backoff. Each needs room under the
  backend's `max_retries` (or the policy's retry budget): one refused is not sent, and the
  attempt's answer stands, with `UO` and `upstream_rq_retry_overflow`. These retries are apart
  from the one resend of a stream an agent left unprocessed, which takes no `max_retries` slot.
- **Outlier detection** does not count a relay's requests, and never ejects a backend: its agents'
  tunnels are the only way to it.
- **Upstream connection limits** (`upstream_max_requests_per_connection`,
  `upstream_max_connection_duration`) never retire a tunnel. A tunnel is the agent's connection,
  which the relay could not make again.

### Agents of google/inverting-proxy

A relay can also take the unmodified agent of
[google/inverting-proxy](https://github.com/google/inverting-proxy), for backends that run it
already. Use MicroProxy's own [agent](#agent) wherever both can run, for one reason above all: **a
backend that fails in the middle of a response looks as if it had finished.** The inverting-proxy
agent ends such a response properly and drops its `Content-Length`, so neither the relay nor the
user can tell that part of it is missing.

These agents call a port of their own, with the relay's tunnel TLS and authenticator:

```java
RelayOptions.builder()
        .authenticator(TunnelTokens.fromFile(Path.of("tunnel-tokens")))
        .route(RelayOptions.Route.host("docs.example.com", "docs"))
        .invertingProxy(InvertingProxyOptions.builder().port(8444).backends(List.of("docs")).build())
        .build();
```

On the command line these are `--tunnel-inverting-proxy-port 8444
--tunnel-inverting-proxy-backends docs`, and `--tunnel-inverting-proxy-path` when the agent's
`-proxy` URL has a path. That URL must end in `/`:

```bash
inverting-proxy-agent -proxy=https://relay.example.com:8444/ -backend=docs -host=localhost:8080
```

- **Backends.** The ones named here are served by these agents alone: any other agent that asks for
  one gets `403`. They take routes, access rules and circuit breakers like others, but no hash
  policy, since agents take requests as they come.
- **Tokens.** The agent has no option for a token. It sends an access token of the Google account it
  finds. For a `TunnelTokens` token, give it a home directory with `.config/gcloud/properties`
  naming an account, and `.config/gcloud/credentials` with that account's `access_token`. For real
  Google credentials, write a `TunnelAuthenticator` that checks them.
- **Agent identity.** The authenticator is asked on every call, and only the agent that took a
  request may answer it. So it must return the same `agentId` for an agent each time, whatever its
  token is by then, or every answer after a new token is refused with `404`.
- **What does not work.** WebSockets and `CONNECT` are answered `501`. So the
  [TCP](#tcp) ports of a backend are out of reach too.
- **Time limits.** The agent gives up on a whole response after `-request-forwarding-timeout` (60
  seconds unless set), however fast it comes. Raise it for long downloads and streams.
- **Users who leave.** The relay cannot tell the agent, so its backend goes on with the request.
- **User identity.** With `-forward-user-id` the agent passes on the user's name as
  `X-Inverting-Proxy-User-ID`. The relay removes fields of that kind from users' requests.

What users get when something goes wrong:

| What happens | Status, [flag](../reference/response-flags.md) |
|---|---|
| no agent has polled in the last 10 seconds | `503`, `UH` |
| no agent takes the request within the connect timeout (at least 1 second), or 100 wait already | `503`, `UO` |
| the agent takes it but never answers | `504`, `UT` |
| the agent's call ends before it has the whole request | `502`, `UC` |
| the agent answers with a `1xx` status, which is all it passes on of a backend that sends one | `502`, details `inverting_proxy_interim_response` |
| the agent's answer has no body length, or more than one (its backend may speak HTTP/1.0) | `502`, details `inverting_proxy_response_framing` |
| the agent's connection ends in the middle of the response | the response is cut |

The relay never sends such a request again, whatever the
[retry policy](upstream-resilience.md#retry-policy) says, since it cannot know whether the agent
that took it acted on it.
`InvertingProxyOptions` has the limits on polls, waiting requests and how long a poll lasts.

## Agent

An agent runs next to the backend and needs no inbound port. Start it with `withAgent`, giving
the relay, the backend's name, the target the requests go to and the token:

```java
import java.net.URI;
import org.microproxy.AgentOptions;
import org.microproxy.HttpProxyServer;
import org.microproxy.MicroProxy;
import org.microproxy.ReverseProxyMode;

HttpProxyServer agent = MicroProxy.bootstrap()
        .withAgent(AgentOptions.builder()
                .relay(URI.create("https://relay.example.com"))
                .backend("notebooks")
                .target(ReverseProxyMode.parse("http://localhost:8080"))
                .token(() -> System.getenv("MICROPROXY_TUNNEL_TOKEN"))
                .build())
        .start();
```

On the command line, `--mode agent:<uri>` and the `--tunnel-*` flags configure the same agent
(see [Reverse tunnels](../reference/cli.md#reverse-tunnels) in the CLI reference).

**Dialing.** The agent opens TLS to the relay with the JVM's default trust, or with
`AgentOptions.Builder.trust(SSLContext)`. It sends the relay's host as SNI, offers ALPN `http/1.1`
(with `http2(true)`, `h2` first: see [Over HTTP/2](#over-http2)), and checks that the relay's
certificate is valid for the host in the relay URI. A relay whose certificate fails these checks
never receives the upgrade, so it never sees the token. The token supplier is called again for
each tunnel, so a rotated token is picked up without a restart. A relay URI with a path, such as
`https://relay.example.com/tunnels/agents`, upgrades at that path; with no path, the agent uses
`/.well-known/microproxy-tunnel`. An `http://` relay is accepted only with
`allowPlaintextForTests(true)`.

**Tunnels.** The agent keeps `connections` tunnels open (default 2, at most 64), so the backend
stays reachable while one reconnects. Tunnel `i` belongs to relay `i` modulo the number of
relays, so with at least as many tunnels as relays each relay gets its share. When a tunnel's own
relay cannot be reached, the tunnel goes to the next relay in the list instead. While it is
there, the agent dials its own relay again at the backoff's pace, and once that relay answers,
the tunnel moves back: the agent sends GOAWAY on the tunnel elsewhere, its streams finish, and
the new tunnel takes its place. So after a relay restarts, the tunnels spread over the relays
again. With fewer tunnels than relays, the later relays only get tunnels while the earlier ones
are down. When a tunnel closes or a dial fails, the agent
waits as `backoff` says (default `RetryBackoff.exponentialWithJitter(1 s, 30 s)`) and dials again.
It never gives up. Failures in a row raise the wait up to the cap. A refused upgrade (`401` for a
wrong token, `403`, `429`) counts as a failure, and so does a tunnel that closes within 10 seconds
of opening. A tunnel that stayed open longer resets the count, so the wait after it is the
shortest one. A refusal is logged at `WARNING`, with a hint about the token for `401` and `403`.
A token that the upgrade cannot carry (it must be a `token68`: letters, digits and `-._~+/`,
optionally ending in `=`) is logged at `WARNING` as a configuration error and counts as a
failure; nothing is dialed with it, and the next dial asks the supplier again.

**Instance.** `AgentOptions.Builder.instance(id)` (`--tunnel-instance`) names the agent's
instance in each upgrade (`MicroProxy-Agent-Instance`). A relay that balances the backend by hash
keeps the requests that hash to the instance on it, across reconnects (see
[Affinity](#affinity)); without one, each tunnel is a member of its own.

**What fails at startup.** Besides a missing target and the listener settings below, an agent
does not start with a backend name that has `_` (`TunnelPrincipal` allows it, but
`MicroProxy-Backend` does not), or with PROXY protocol on its listener (`withAcceptProxyProtocol`):
the relay starts each tunnel with HTTP/2, not with a PROXY header.

**Serving.** On each tunnel the agent is the HTTP/2 server, and every stream the relay opens is
served as a reverse-mode request to the target and nowhere else: `:authority` is replaced by the
target's host as in [Reverse proxy mode](reverse-proxy.md#reverse-proxy-mode), a stream with an
absolute `:path` is reset, and a `CONNECT` reaches only the TCP ports the agent allows, else it
gets `403` (see [TCP](#tcp)). The agent's filters, scripts, HTTP cache,
WARC recording and access logs apply as on any reverse proxy. The client address they see is the
relay's. The agent offers HTTP/2 to an `https://` target unless `withHttp2Upstream(false)` turns
it off, so gRPC crosses. An `h2c://` target (HTTP/2 with prior knowledge, such as a cleartext
gRPC server) is spoken to in HTTP/2 only, so an agent with one does not start with
`withHttp2Upstream(false)`. The agent's HTTP/2 settings
([HTTP/2 limits](http2.md#limits)) apply to the tunnels: `maxConcurrentStreams` bounds how many requests
the relay may send down one tunnel at a time. A cancelled request counts until the agent
has finished its exchange. `maxRapidResets`, `maxResets` and `maxEmptyFrames` do not apply to what the
relay's users cause (cancelled and refused requests, empty trailers), since all of them share the
tunnel; the relay applies those limits to each HTTP/2 connection of its users.

**Its own listener.** An agent still binds a listener, for local checks. Unless `withPort` or
`withAddress` gives another, it is `127.0.0.1` on any free port, so the agent does not publish
the backend. It serves HTTP/2 with prior knowledge only (h2c), to the same target. It has no TLS
of its own: `withSslContextSource` with `withAgent` fails at startup. The
[admin listener](../observability/admin.md)'s `/live` and `/ready` work as on any proxy.

**Keepalive and idle tunnels.** A tunnel's idle timeout is the agent's
`withIdleConnectionTimeout` (default 70 s). Every frame counts as activity, the relay's PINGs
included, so a relay that pings more often than that keeps an idle tunnel open. When a relay goes
silent, without closing the connection, and no stream is open, the agent sends GOAWAY once the
idle timeout passes, closes the tunnel and dials again.

The agent also checks each tunnel itself, whatever the idle timeout (`Duration.ZERO` included)
and while streams are open, for example a long poll that waits on the backend. After 30 seconds
with no frame from the relay, it sends a PING. If no frame arrives within 10 more seconds, it
closes the tunnel and dials again. A relay that pings more often than every 30 seconds (the
relay's default is 20 s) never gets one of these PINGs.

**Client connection limits.** The agent's limits on client connections are for its own
listener's clients, not for its tunnels: `max_requests_per_connection` and
`max_connection_duration` ([protocol policies](protocol-policies.md)) never retire a tunnel, the
[overload manager](overload-manager.md)'s `disable_http_keepalive` sends it no GOAWAY, and
`reduce_timeouts` leaves its idle timeout as configured. A tunnel is the relay's only way to the
backend: one retired would leave the relay's users with `503` until the agent dialed again. The
requests on a tunnel still get the per-request limits, `stop_accepting_requests` and the reduced
`stream_idle_timeout` included.

**Stopping.** `stop()` sends GOAWAY on every tunnel, so the relay sends it no new streams, and
lets the streams in flight finish for up to the drain time (`withDrainTime`, default 10 s). The
agent then stops dialing and closes what is left. `drain(...)` and the admin's
`/drain_listeners?graceful` do the same, and `abort()` closes the tunnels at once. A
non-graceful `/drain_listeners` stops dialing new tunnels and leaves the open ones alone.

**Through an outbound proxy.** An agent that can reach the relay only through an HTTP proxy
dials it with `CONNECT`. Give the proxy with `AgentOptions.Builder.via(URI)`:
`http://[user:password@]host[:port]` (default port 80), or `https://...` for TLS to the proxy
as well (default port 443, checked with the JVM's default trust or
`viaTrust(SSLContext)`). The agent connects to the proxy and sends
`CONNECT relay-host:port` with `Proxy-Authorization: Basic` when the URI has credentials;
percent-encoded characters in them are decoded first. It then opens TLS to the relay inside the
tunnel, so the relay's certificate is checked as on a direct dial, and the proxy sees neither
the token nor the requests. A proxy that refuses (`407` for missing or wrong credentials, or any
other status but `2xx`) or answers in something other than HTTP/1 (a SOCKS or SSH port, say)
counts as a failed dial: it is logged at `WARNING`, with a hint about the credentials for `407`,
and the agent waits as `backoff` says before it tries again. A proxy that cannot be reached,
closes the connection before it answers, or does not answer within the TLS handshake timeout
(`withTlsHandshakeTimeout`, default 10 s) is a failed dial too, logged at `INFO` like any other.
A proxy URI, like a relay URI, must have a port of 1 to 65535 if it names one; the builder
refuses one that does not. `noProxy(NoProxyRules)` lists relays to dial directly, in `NO_PROXY`
syntax (`localhost,.corp,10.0.0.0/8`). The agent ignores `HTTPS_PROXY` and `NO_PROXY` unless
the builder calls `viaEnvironment()`, which reads `https_proxy` or `HTTPS_PROXY` (a value
without a scheme is `http://`) and `no_proxy` or `NO_PROXY` once, when it is called.
`http_proxy` and `ALL_PROXY` are not read. This proxy is for the tunnels only: `--upstream-proxy`,
the `upstream_proxy` properties and `withChainProxyManager` apply to the requests the agent
forwards to its target, not to its way to the relay. SOCKS and HTTP/2 proxies are not supported
for the tunnels.

```java
AgentOptions.builder()
        .relay(URI.create("https://relay.example.com"))
        .backend("notebooks")
        .via(URI.create("http://agent:secret@proxy.corp:3128"))
        .noProxy(NoProxyRules.parse("localhost,.corp"))
        .build();
```

On the command line, pass `--tunnel-via http://agent:secret@proxy.corp:3128` (or `--tunnel-via env`
to read `HTTPS_PROXY`/`NO_PROXY`, or `--tunnel-via off` to override a config file) and
`--tunnel-no-proxy localhost,.corp` (properties `tunnel_via` and `tunnel_no_proxy`).

## Routing

A relay picks the backend of each user request with its routes (`RelayOptions.Builder.route`), tried
in order; the first that matches decides. A request no route matches goes to
`RelayOptions.defaultBackend`, or is answered `502` (`NR`) when there is none. Without routes, every
request goes to the default backend.

```java
MicroProxy.bootstrap()
        .withPort(8080)
        .withRelay(RelayOptions.builder()
                .tunnelPort(8443)
                .tls(() -> ca.serverContext("relay.example.com"))
                .authenticator(TunnelTokens.fromFile(Path.of("tunnel-tokens")))
                .route(RelayOptions.Route.header())                             // MicroProxy-Backend
                .route(RelayOptions.Route.hostSuffix(".relay.example.com"))     // <backend>.relay.example.com
                .route(RelayOptions.Route.host("grafana.example.com", "grafana"))
                .route(RelayOptions.Route.pathPrefix("/nb/", "notebooks", true)) // /nb/tree -> /tree
                .defaultBackend("notebooks")
                .build())
        .start();
```

On the command line, `--tunnel-routes` (property `tunnel_routes`) gives the same routes as text,
separated by commas or spaces: `header,host-suffix:.relay.example.com,host:grafana.example.com=grafana,path-strip:/nb/=notebooks`
(and `flow`, for the backend a script asks for).

| Route | Text | Matches |
|---|---|---|
| `Route.hostSuffix(".relay.example.com")` | `host-suffix:.relay.example.com` | A host of one label before the suffix, which is the backend: `notebooks.relay.example.com` goes to `notebooks`. `a.b.relay.example.com`, or a label that is not a backend name, does not match. |
| `Route.host(host, backend)` | `host:<host>=<backend>` | That host only. |
| `Route.pathPrefix(prefix, backend)` | `path:<prefix>=<backend>` | The prefix and the paths below it, by whole segments: `/nb/` (the same as `/nb`) matches `/nb`, `/nb/` and `/nb/tree`, not `/nbx`. |
| `Route.pathPrefix(prefix, backend, true)` | `path-strip:<prefix>=<backend>` | The same, and the agent gets the path without the prefix: `/nb/tree?x=1` becomes `/tree?x=1`, `/nb` becomes `/`. |
| `Route.header()` | `header` | A request with a `MicroProxy-Backend` header: the backend it names, in lower case. |
| `Route.header(name)` | `header:<name>` | The same, with another header. |
| `Route.flow()` | `flow` | A request a filter or script asked a backend for (`FlowContext.requestTunnelBackend`, `ctx.tunnel_backend`): that backend. |

**Hosts.** The host is the request's `Host` (`:authority` over HTTP/2 and HTTP/3), compared without
its port or a final dot and in lower case.

**Paths are normalized before matching**, as [URL rules](addons.md#filter-expressions) normalize them: escapes of
unreserved characters are decoded and dot segments removed. So `/nb/../admin` and `/nb/%2e%2e/admin`
are `/admin`, never under `/nb`. A request that a path prefix decided reaches the agent with that
normalized path and its query, so the backend gets the path routing saw. Escaped slashes and
backslashes (`%2F`, `%5C`) stay escaped, so `/nb%2F..` is under no prefix. A request whose route
would change if those, or a raw backslash, were slashes, such as `/x%2F..%2Fnb/secret`, is answered
`400`: its backend might read them as separators. This normalization moves to the shared path
normalization of [issue #93](https://github.com/mahmoudimus/MicroProxy/issues/93) (item 10) once
that lands.

**The header is the routing hook.** Routes run after the request's `clientToProxyRequest` filters
and scripts' `on_request`, so a filter or script that sets `MicroProxy-Backend` picks the backend:

```python
def on_request(req, ctx):
    req.headers.remove("MicroProxy-Backend")   # the script alone decides
    if req.path.startswith("/ops/"):
        req.headers["MicroProxy-Backend"] = "grafana"
    return None
```

With a header route, a user's own header counts too, unless a filter removes it first, as above. A
request without the header, or with an empty one, goes on to the next route; one with two backends
in it is answered `400`. Without a header route, the header picks nothing.

**Or the script asks for the backend.** With a flow route (`Route.flow()`, `flow` in
`--tunnel-routes`), a script sets `ctx.tunnel_backend`, and a Java filter calls
`FlowContext.requestTunnelBackend`, in place of a header. The user cannot ask for a backend this
way, so nothing needs removing first:

```python
def on_request(req, ctx):
    if req.path.startswith("/ops/"):
        ctx.tunnel_backend = "grafana"
    return None
```

The request holds for that exchange only; `None` withdraws it. `authenticate`, which runs first
for the same exchange, may set it too. A value that is not a backend name fails the hook, and the
request is answered `500` (by `authenticate`, rejected); the error does not repeat the value. A Java
filter's `requestTunnelBackend` with such a name throws `IllegalArgumentException`, which fails the
exchange as any filter's exception does: the client's HTTP/1 connection is closed, or its HTTP/2
or HTTP/3 stream reset. A request nothing asked a backend for goes on to
the next route, and the flow route takes its place among the others: after a host route, it decides
only what that route did not. As with a header route, a backend the relay does not know and that
has no agent connected is answered `404`. Read, `ctx.tunnel_backend` is the backend routing picked
(in `on_response`), which an earlier route may have chosen over the one asked for, else the one
asked for, else `None`. Without a flow route, asking changes
nothing.

**Header routes and the HTTP cache.** The [HTTP cache](caching.md) keys its entries on the
request's URL, its `Host` and path. Host and path routes route by those, so a cached response only
answers requests for the backend that sent it. A header, or a script, picks a backend the key does
not name, so a relay with a header route or a flow route does not start with a cache
(`withHttpCache`, `--cache-dir`, `--cache-memory`, or an `HttpCache` among its filters). A cached response is served before routing:
while a backend's agents are away, its fresh entries still answer.

**What the agent sees.** The relay removes `MicroProxy-Backend`, with or without a header route, and
every header a header route reads, before the request goes down a tunnel. An agent never learns how
its requests were routed, and a user cannot pass a routing header on to a backend.

**Which backends users reach.** A route can only send a request to a backend:

- that a host or path route, or `defaultBackend`, names;
- that the token file has tokens for (`TunnelTokens`, also inside `TunnelAuthenticator.anyOf`);
- that `RelayOptions.Builder.backends(...)` (`--tunnel-backends`, `tunnel_backends`) declares, for agents that present client certificates;
- or that has an agent connected now, even one that has paused its tunnel while its target is
  unhealthy (see [Several agents and draining](#several-agents-and-draining)).

A host suffix or header that names any other backend is answered `404` (`NR`,
`proxy_failure:unknown_backend`), and the answer does not echo the name. A backend the relay knows
whose agents are all away is answered `503` (`UH`). Each tunnel serves the one backend its agent
authenticated for, so no route can send one backend's requests to another's agent.

## Several agents and draining

A backend may have several agents, each with its own tunnels, on one relay or several. The relay
sends each user request to the backend's tunnel with the fewest open streams that has room (see
[User requests](#user-requests)). What happens when an agent leaves:

- **It stops** (`stop()`, `drain(...)`, the admin's `/drain_listeners?graceful`). It sends GOAWAY
  on its tunnels. The relay takes them out of the backend's tunnels at once, so new requests go to
  the other agents, while the streams in flight on them finish, bodies and all.
- **It drops** (the process dies, the network fails). Requests in flight on its tunnels are
  answered `502`, or the user's connection is reset if the response had begun. They are not sent
  again, since the agent may have processed them. New requests go to the other agents.
- **No agent is left.** Requests get `503` with the `UH` flag.

**Health checks.** An agent can check its target with `AgentOptions.Builder.healthCheck(path,
interval, timeout, unhealthyThreshold, healthyThreshold)`. Every `interval` it sends `GET path` to
the target the way the agent's own requests go there. It takes the route the chained proxy manager
gives that request, if the agent has one: an HTTP chained proxy gets an `http://` target's request
in absolute form and a `CONNECT` for the others, a SOCKS one a tunnel, and a route that fails falls
over to the next. Otherwise it connects directly, resolving the target with the agent's server
resolver (`withServerResolver`, DNSSEC) and binding its local address. A PROXY protocol header goes
first where the agent's requests send one (`withSendProxyProtocol`). An `h2c://` target gets
HTTP/2 with prior knowledge. TLS to an `https://` target uses the MITM manager's
`serverSslContext(host, port)` when the agent has one, and the JVM's default otherwise; it offers
ALPN `h2` and `http/1.1` when HTTP/2 to servers is on (`withHttp2Upstream`, on for agents) and
nothing otherwise, and speaks HTTP/2 if the target chooses `h2`, so an HTTP/2-only target such as a
gRPC server is checked over HTTP/2. Anything else gets HTTP/1.1. The probe does not pass through
the agent's filters, does not count in its stats or access log, and bypasses
[circuit breakers and outlier detection](upstream-resilience.md). A `2xx` answer within
`timeout` passes. Anything else fails: another status, an error, or no answer in time. A target
starts healthy. After `unhealthyThreshold` failures in a row it is unhealthy, and after
`healthyThreshold` passes in a row healthy again. The changes are logged at `WARNING` and `INFO`.

```java
AgentOptions.builder()
        .relay(URI.create("https://relay.example.com"))
        .backend("notebooks")
        .target(ReverseProxyMode.parse("http://localhost:8080"))
        .healthCheck("/healthz", Duration.ofSeconds(5), Duration.ofSeconds(2), 3, 2)
        .build();
```

While its target is unhealthy, the agent keeps its tunnels connected but **pauses** them: each
sends `SETTINGS_MAX_CONCURRENT_STREAMS` 0, and so does the preface of each tunnel it opens
meanwhile. The relay then opens no new streams on them, and routes the backend's requests to its
other agents, while the streams in flight finish. When every agent of a backend has paused, the
relay answers `503` with the `UH` flag at once, as with no agent: a paused agent is not one to
wait for. A request the relay sent before it read the new setting is refused by the agent
(`REFUSED_STREAM`), unprocessed, and the relay sends it again on another agent. Such refusals do
not count towards the agent's rapid-reset limit until the relay has acknowledged the setting,
and from then on the relay sends no request to that agent, not even one it had already assigned to it.
When the target is healthy again, the tunnels send the configured limit
([`maxConcurrentStreams`](http2.md#limits)) and take requests again, on the same connections.

The issue asks for GOAWAY while the backend is unhealthy. HTTP/2's GOAWAY is final: a connection
that sent it can never take new streams again, so the tunnel would have to close and be dialed
again once the backend recovers. A stream limit of 0 has the same effect on routing and keeps the
tunnel. An agent without a health check never changes its limit.

On the command line, configure the same probe with `--tunnel-health-check` (property
`tunnel_health_check`): `--tunnel-health-check /healthz` uses defaults (`interval=5s`, `timeout=2s`,
`unhealthy=3`, `healthy=2`), or override any field with
`--tunnel-health-check /healthz,interval=5s,timeout=2s,unhealthy=3,healthy=2` (units `ms`, `s`, `m`,
`h`; `off` disables a config file's check).

### Affinity

A backend can send the same requests to the same agent: a session that keeps state in one
process, such as a notebook kernel, stays with it. Give the relay the backend's hash policies with
`RelayOptions.Builder.backend(name).hashPolicies(policies)`, or `--tunnel-hash-policy
<backend>=<policy>` (repeatable, in order; property `tunnel_hash_policy`, entries separated by
spaces). The policies are a reverse proxy route's ([Balancing by
hash](reverse-proxy.md#balancing-by-hash)): `header=<name>`, `cookie=<name>[;ttl_ms=<ms>][;path=<path>]`,
`source_ip` and `query_parameter=<name>`, each with `;terminal` last if terminal. At most one
of a backend's policies may give a cookie (`ttl_ms`).

```bash
--tunnel-hash-policy 'notebooks=cookie=nb-affinity;ttl_ms=86400000'
```

Each request's hash falls to a member of a ring of the backend's agents (Envoy's ring hash, every
member weighing the same, with 160 points each however many members there are, as ketama
has). A member is an **agent instance**:

- An agent that names its instance (`AgentOptions.Builder.instance(id)`, `--tunnel-instance <id>`,
  property `tunnel_instance`; sent as `MicroProxy-Agent-Instance`) is one member with all its
  tunnels, and stays the same member when they reconnect, the relay restarts, or the agent
  restarts with the same id. Give it a name that is stable and unique among the backend's agents,
  such as its host's or pod's. Instances are told apart by the agent's identity too: two agents
  with different credentials never share a member, whatever they name.
- An agent that names none is a member per tunnel, so its requests move when that tunnel
  reconnects.

The request goes on the member's tunnel with the fewest streams. When the member has no tunnel
with room (all at their stream limit, or paused at `SETTINGS_MAX_CONCURRENT_STREAMS` 0), or the
request has no hash (no policy found a value), it goes to the backend's tunnel with the fewest
streams, as without policies. A paused tunnel stays a member: its requests come back once it
takes streams again, and no other request moves. A tunnel that leaves the request unprocessed is avoided as before: the request goes
again on another of the member's tunnels if it has one. Members join and leave the ring as their
first tunnel connects and their last goes away (`GOAWAY`) or closes. A member that joins takes
requests from the others, and one that leaves gives its own to them, but no request moves between
two members that stay.

Affinity is best effort: while members join or leave, a request can land on another member. The
relay picks the member under the lock that reserves the stream; if the members changed since its
ring was made, or the member's tunnel went away before it took the stream, it picks once more on
the new ring, and after that goes to the tunnel with the fewest streams.

A cookie policy with `ttl_ms` gives a request without the cookie a new random one, set on its
response (`HttpOnly`, and `Secure` over TLS), unless the response sets that cookie itself. A
`CONNECT` through the relay, and a WebSocket over HTTP/2 or HTTP/3 (an extended `CONNECT`), is
balanced by its hash too, but never gets a cookie: a policy's made one leaves it unbalanced.

The relay counts each stream of a request with a hash in `affinity_hit` (on its member) or
`affinity_miss` (another; also when the members changed again while it picked once more), and `/tunnels`
shows the instance each tunnel named.

## Authentication

The relay asks its `TunnelAuthenticator` about each upgrade (see [Relay](#relay)). It answers
`401` when the authenticator accepts nothing, and `403` when the credential is valid for another
backend than the one `MicroProxy-Backend` names. Three authenticators come with MicroProxy:

- **`TunnelTokens`**: a bearer token per backend, from a file or an environment variable.
- **`CertificateTunnelAuthenticator`**: a TLS client certificate that names the backend.
- **`TunnelAuthenticator.anyOf(...)`**: accepts an agent when any of the authenticators it
  combines does, for example a token or a certificate.

An embedder can write its own; it gets the agent's `TunnelHello`, with the backend, the
`Authorization` field, the agent's address and the TLS session.

### Client certificates

A relay asks agents for a client certificate only on its tunnel port, and only when it is given
the CAs that issue them (`RelayOptions.Builder.agentTrust`):

```java
X509Certificate agentCa = ...; // the CA that issues your agents' certificates
MicroProxy.bootstrap()
        .withPort(8080)
        .withRelay(RelayOptions.builder()
                .tunnelPort(8443)
                .tls(new KeyStoreSslContextSource(Path.of("relay.p12"), password))
                .agentTrust(List.of(agentCa))
                .authenticator(CertificateTunnelAuthenticator.builder()
                        .dnsSuffix("agents.example.com")  // optional
                        .build())
                .build())
        .start();
```

- **Verification.** The TLS handshake checks the agent's certificate against those CAs: the
  chain, the validity dates, and the extended key usage, which must allow `clientAuth` when the
  certificate has one. Revocation is not checked. A certificate that fails these checks fails the
  handshake, before any HTTP, so the authenticator never sees it. A failed handshake counts
  towards the address's upgrade attempts.
- **Asked for, or required.** When the authenticator accepts nothing but certificates (a
  `CertificateTunnelAuthenticator`, alone or in an `anyOf` of only those), an agent without a
  certificate fails the handshake. With `anyOf(tokens, certificates)` the relay only asks for one,
  and an agent without a certificate goes on to show its token.
- **The user listener is unchanged.** `agentTrust` does not make it ask its clients for a
  certificate, even when the tunnel port uses the listener's TLS, and a certificate it takes is
  never an agent's (see [Agents on the user listener](#agents-on-the-user-listener)). `agentTrust`
  without a tunnel port does not build.
- **The relay's own certificate.** With `agentTrust`, the relay builds the tunnel port's TLS from
  the certificate and key its `SslContextSource` gives (`getKeyMaterial`), as
  `KeyStoreSslContextSource` and `SelfSignedSslContextSource` do. A source that gives only an
  `SSLContext` is refused at startup. Each handshake gets the certificate the source gives for
  the agent's SNI name, or, for a name it has none for, the one it gives without a name, as the
  HTTP/3 listener does.

A certificate names backend `<name>` with any of:

| Name | Example for `notebooks` | Counts |
|---|---|---|
| Subject alternative name URI `urn:microproxy:backend:<name>` | `URI:urn:microproxy:backend:notebooks` | Always |
| Subject alternative name DNS name `<name>.<suffix>` | `DNS:notebooks.agents.example.com` | With `dnsSuffix("agents.example.com")`. Only one label counts, so `*.agents.example.com` names no backend. |
| Subject common name `<name>` | `CN=notebooks` | With `matchCommonName(true)`, off by default |

The agent's identity in logs and the admin listing is the certificate's subject, such as
`CN=agent-7,O=Example`. A certificate that names only other backends gets `403`, so a
certificate for `grafana` cannot open a tunnel for `notebooks`. A certificate may name several
backends, and serves each of them.

An agent presents its certificate with `AgentOptions.Builder.clientKeyMaterial`:

```java
KeyStore store = KeyStore.getInstance("PKCS12");
try (InputStream in = Files.newInputStream(Path.of("agent.p12"))) {
    store.load(in, password);
}
MicroProxy.bootstrap()
        .withAgent(AgentOptions.builder()
                .relay(URI.create("https://relay.example.com:8443"))
                .backend("notebooks")
                .target(ReverseProxyMode.parse("http://localhost:8080"))
                .clientKeyMaterial(KeyMaterial.fromKeyStore(store, null, password))
                .build())
        .start();
```

The agent presents the certificate whenever the relay asks for one, and checks the relay's
certificate with the JDK's default trust store, or with `trust(...)` when that context comes from
`SslContexts` or `CertificateAuthority.clientContext()`. A `trust(...)` context of another kind
cannot be combined with `clientKeyMaterial`; put the key in that context's key manager instead.
Without `trust(...)`, a JVM default the application replaced with `SSLContext.setDefault` counts
as such a context: unless `SslContexts` made it, the agent refuses to start, rather than check
the relay with the trust store instead of that context's trust.

Any CA can issue agent certificates. With OpenSSL 3, for example, the agent makes a key and a
request, and the CA signs it, keeping the request's extensions:

```sh
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
    -keyout agent.key -subj "/CN=agent-7" \
    -addext "subjectAltName=URI:urn:microproxy:backend:notebooks" \
    -addext "extendedKeyUsage=clientAuth" -out agent.csr
openssl x509 -req -in agent.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
    -days 365 -copy_extensions copy -out agent.pem
```

In Java, `org.microproxy.tls.CertificateBuilder` has `addSubjectAltNameUri` and
`extendedKeyUsage(false, true)` for such certificates.

On the command line, pass `--tunnel-agent-ca ca.pem` on the relay (with `--tunnel-port`; matches
SAN URI `urn:microproxy:backend:<name>`, and combines with `--tunnel-tokens` when both are given;
DNS suffix and common-name matching remain Java API options on `CertificateTunnelAuthenticator`).
On the agent, pass `--tunnel-client-cert agent.pem --tunnel-client-key agent.key` (adding
`--tunnel-client-key-password` for an encrypted PKCS#8 key), a combined PEM file, or a PKCS#12/JKS
key store via `--tunnel-client-cert agent.p12 --tunnel-client-key-password <pw>` (properties
`tunnel_agent_ca`, `tunnel_client_cert`, `tunnel_client_key`, `tunnel_client_key_password`).

### Per-backend user access

A relay can enforce access rules per backend, as inverting-proxy's `endUser` does, while leaving
public backends open without credentials. Configure a user authenticator with
`RelayOptions.Builder.userAuthenticator(ProxyAuthenticator)` and per-backend rules with
`RelayOptions.Builder.backend(name).access(...)`:

```java
MicroProxy.bootstrap()
        .withPort(8080)
        .withRelay(RelayOptions.builder()
                .tunnelPort(8443)
                .tls(new KeyStoreSslContextSource(Path.of("relay.p12"), password))
                .authenticator(TunnelTokens.fromFile(Path.of("tunnel-tokens")))
                .route(RelayOptions.Route.hostSuffix(".relay.example.com"))
                .userAuthenticator(OriginBasicAuthenticator.ofUsers("Relay",
                        Map.of("alice", "alice-pw", "bob", "bob-pw")))
                .backend("docs").access(RelayOptions.Access.PUBLIC)
                .backend("notebooks").access(RelayOptions.Access.users(Set.of("alice")))
                .build())
        .start();
```

- **Rules.** `Access.PUBLIC` needs no credentials and never invokes `userAuthenticator`.
  `Access.AUTHENTICATED` allows any user accepted by `userAuthenticator` (or named by a
  `clientToProxyRequest` filter) and is the default for unlisted backends whenever
  `userAuthenticator` is set. `Access.users(...)` allows only the named users (exact,
  case-sensitive match). Any backend named with `backend(name)` is also a known backend for routing.
- **Origin-style `401` and `403`.** Because access rules depend on the routed backend,
  `userAuthenticator` runs after routing (with `FlowContext.tunnelBackend()` already set) on both
  HTTP requests and `CONNECT`. Missing or invalid credentials answer `401 Unauthorized` with
  `WWW-Authenticate` (never `407`), using `OriginBasicAuthenticator` or any 2-arg
  `ProxyAuthenticator` (such as a `(user, password) -> ...` lambda migrated from
  `withProxyAuthenticator`) for HTTP Basic in `Authorization` (RFC 7617), a custom
  `AuthResult.reject(HttpResponse)` for Bearer tokens or other schemes, or a default `401` Basic
  challenge when `AuthResult.reject()` carries no response. An authenticated user who is not listed
  for the backend gets `403 Forbidden`. Refused requests never open a tunnel stream or reach the
  agent's origin.
- **Per-request isolation and identity.** Every non-public request is checked independently (never
  cached across HTTP/1.1 keep-alive requests or HTTP/2 and HTTP/3 streams). The accepted user name
  is recorded on the exchange's `ClientDetails`, so `MicroProxy-User` (see
  [User identity](#user-identity)) and `%MP_USER%` receive it; a `403` refusal also records the
  denied user in `%MP_USER%` with flag `UAEX` and details `access_denied`.
- **Filters, scripts, and global `withProxyAuthenticator`.** Without `userAuthenticator`, a Java
  `clientToProxyRequest` filter that sets `ClientDetails.setUserName(...)` satisfies
  `Access.AUTHENTICATED` and `Access.users(...)` (unauthenticated requests to those backends get
  `401`, wrong users `403`). A Starlark script's `ctx.user` is read-only; to authenticate from a
  Starlark script per backend, define `authenticate(req, ctx)` and pass the `ScriptedProxy` to
  `RelayOptions.Builder.userAuthenticator(...)` rather than `withProxyAuthenticator`. Setting
  `withProxyAuthenticator` alone on a relay still authenticates every backend globally before
  routing with proxy-style `407`, and cannot be combined with `userAuthenticator` or
  `backend(...).access(...)`. A relay with `userAuthenticator` or non-public backend access rules
  also refuses to start with an HTTP cache, which would otherwise answer before routing and access
  checks.

On the command line, pass `--tunnel-user-auth users.txt` (UTF-8 `user:password` lines, `#` comments
and blank lines skipped; backed by `OriginBasicAuthenticator`) and repeatable
`--tunnel-backend-access` rules (`docs=public`, `notebooks=users:alice,bob`, `api=authenticated`,
separated by `;` or spaces; properties `tunnel_user_auth` and `tunnel_backend_access`).

## User identity

The relay tells the agent who the user is in `MicroProxy-User`, as inverting-proxy's
`--forward-user-id` does, and the agent passes it to the backend only when told to:

- **The user's own is removed.** As a user request arrives, after authentication and before the
  relay's filters, scripts and cache see it, the relay removes every `MicroProxy-User` field the
  user sent: in any case (`microproxy-user` from HTTP/2 or HTTP/3), every copy of it, and the
  `MicroProxy_User` spelling, which CGI-style servers read as the same variable
  (`HTTP_MICROPROXY_USER`). The field is removed from request trailers too.
- **The relay sets it.** Before `proxyToServerRequest` filters run, the relay sets
  `MicroProxy-User` to the user it authenticated: `ClientDetails.getUserName()` of the request's
  flow. Each request starts with the name the `ProxyAuthenticator` accepted for it (on HTTP/2 and
  HTTP/3, for the stream itself), or with none without an authenticator, and a filter or script
  may set another for that request alone. A name set for one request never goes with a later
  request on the same connection, nor with another stream, so a filter that authenticates
  requests one by one (from a cookie, say) sets the name on each. Without a user the field is not
  sent. A filter cannot forge or alter the field in `proxyToServerRequest` either: the relay
  re-applies it from `ClientDetails.getUserName()` after `proxyToServerRequest` completes.
- **Request mirroring on a relay.** Because [`RequestMirror`](mirroring.md) copies requests in
  `proxyToServerRequest` after the relay attaches `MicroProxy-User` (and only strips hop-by-hop
  headers, not `Authorization` or `MicroProxy-User`), mirrored copies receive both the relay-set
  `MicroProxy-User` header and any client `Authorization` header. Keep the mirror target on a
  trusted network, or exclude sensitive requests with `RequestMirror.Builder.when(...)` or
  `req.mirror = False`.
- **Names outside ASCII.** A name with characters outside ASCII (`Łukasz`, `José`) goes as its
  UTF-8 bytes, as inverting-proxy's does; the backend should decode the field as UTF-8. A name
  with control characters, or with leading or trailing whitespace, is not sent.
- **The agent passes it on only when configured.** The agent removes `MicroProxy-User` from each
  request before its filters, unless `AgentOptions.Builder.forwardUser(true)` (`--tunnel-forward-user`)
  is set. Even then it keeps the field only on requests that came down a tunnel, never on one from a
  client of the agent's own listener, and never in trailers.
- **Authorization.** `AgentOptions.Builder.stripAuthorization(true)` (`--tunnel-strip-authorization`)
  removes `Authorization` (and `Authorization` in trailers) before the agent's filters, so the
  credentials a user gave the relay never reach the backend. A filter or script on the agent may
  still set one of its own for the backend.

```java
MicroProxy.bootstrap()
        .withAgent(AgentOptions.builder()
                .relay(URI.create("https://relay.example.com:8443"))
                .backend("notebooks")
                .target(ReverseProxyMode.parse("http://localhost:8080"))
                .token(() -> System.getenv("MICROPROXY_TUNNEL_TOKEN"))
                .forwardUser(true)
                .stripAuthorization(true)
                .build())
        .start();
```

The backend should take `MicroProxy-User` only from the agent: it is a plain request field, and
anyone else who can reach the backend can send one.

A relay's cache never sees the field on a request, so `Vary: MicroProxy-User` from the backend
never matches a cached response to another user's request. A response that depends on the user
should still say `Cache-Control: private` (or `no-store`), as for any shared cache.

Access logs show the backend and the agent of each request with `%MP_TUNNEL_BACKEND%` and
`%MP_TUNNEL_AGENT%`; filters and trackers read them as `FlowContext.tunnelBackend()` and
`FlowContext.tunnelAgent()` (see [Access-log format](../reference/access-log-format.md)):

- On the relay, the backend is the one routing picked, recorded even when no agent then takes the
  request (`503`, `UH`). The agent is the identity its authenticator gave it (`tunnel-tokens#2`,
  or a client certificate's subject), recorded once a stream is opened on its tunnel.
- On the agent, the backend is its own, and the agent is the tunnel that carried the request, as
  `tunnel-<n>@<relay URI>`: the agent does not know the name its relay gave it.

## TCP

A relay also carries TCP to the agents, for a database, SSH or any other TCP service next to the
backend. A user sends `CONNECT <backend>.relay.example.com:<port>` to the relay, and the agent
opens that port on its own host. Only the ports listed on the agent can be opened; an agent
allows none unless configured.

On the agent, list the ports with `AgentOptions.Builder.tcpPorts`, or `--tunnel-tcp-ports`
(property `tunnel_tcp_ports`) on the command line:

```java
AgentOptions.builder()
        .relay(URI.create("https://relay.example.com"))
        .backend("db")
        .target(ReverseProxyMode.parse("http://localhost:8080"))
        .tcpPorts(Set.of(5432, 22))
        .build();
```

```sh
java -jar microproxy.jar --mode agent:https://relay.example.com --tunnel-backend db \
    --tunnel-to http://localhost:8080 --tunnel-tcp-ports 5432,22 --tunnel-token-file db.token
```

The ports are opened on the target's host (`localhost` here). `tcpHost(String)` names another
host, such as `10.0.0.5`, from the Java API; there is no flag for it yet.

A user reaches the port with any client that can tunnel through an HTTP proxy with `CONNECT`
(through an HTTPS proxy, for the relay's TLS listener), naming `db.relay.example.com:5432`.

**How it crosses.** The relay routes the `CONNECT` like any request (see [Routing](#routing)),
but by the host the `CONNECT` names, not its `Host` field. A host route or a host-suffix label
picks the backend, as does a header route, a filter or script that sets the header, or the
default backend; no path prefix matches a `CONNECT`. The relay then opens a stream on one of the
backend's tunnels with `CONNECT <backend>:<port>`, since it does not know the agent's host. The
agent changes that to `<host>:<port>` before its authentication, filters and scripts see the
request. It connects when the port is listed and the host is its own, and answers `403`
otherwise. Once the agent answers `200`, the relay answers the user's `CONNECT` with `200` and
relays bytes both ways. HTTP/2 flow control applies, and one side's end of stream (a TCP
half-close) crosses to the other while the other direction stays open.

**What the agent allows.** A `CONNECT` stream may name only the agent's host, which the agent
compares as text, ignoring case, without resolving it. On an agent whose host is `localhost`,
`127.0.0.1`, `localhost.`, `[::1]` and every other host get `403`. An IPv6 host matches only as
written in `tcpHost` (`[::1]` is not `[0:0:0:0:0:0:0:1]`). The port must be given and listed. A
plain reverse proxy, and the agent's own listener, still refuse every `CONNECT` with `400`: only
the tunnels from the relay take one.

**Hooks and logs.** On the agent the connection is a `CONNECT` tunnel like any other: its
filters see the request, and its [TCP hooks](tcp-hooks.md) (`withTcpInterceptor`) see the bytes
with the agent's host and port as the server. On the relay,
the user's `CONNECT` passes the relay's authentication, filters and limits (including
`tunnel:<backend>`'s `max_pending_requests` and `max_requests` circuit-breaker slots, held for
the tunnel's lifetime; see [Limits and upstream resilience](#limits-and-upstream-resilience));
the relay's own TCP hooks see it with the server `<backend>:<port>`. With [tracing](../observability/opentelemetry.md)
on, the relay's `CONNECT` stream carries the relay's `traceparent`: the agent's tunnel span is a
child of the relay's, which is a child of the user's, so one trace runs from the user through the
relay and the agent to the server. The relay's `CONNECT` stream carries none of the user's other
fields.

When a `CONNECT` cannot cross:

| Case | Answer |
|---|---|
| The port is not listed on the agent, or the stream names another host. | `403` from the agent, passed on to the user. Details `tunnel_tcp_refused` on the agent. |
| The agent's host refuses the connection or cannot be reached. | `502` from the agent, passed on to the user. |
| The backend is unknown, has no agent connected, or no route matches. | As for any user request: `404`, `503` (`UH`), `502` (`NR`). |
| The agent leaves the stream unprocessed (`REFUSED_STREAM`, or `GOAWAY` below it). | The relay tries once more, on another agent when there is one, then answers `502`. |

## Slow and lossy links

All of a tunnel's requests share one TCP connection, so a large download and the small requests
beside it compete for it. The streams take turns to write, one DATA frame of at most 16 KiB each.
That does not help with what the kernel has already accepted: a small response queues behind it,
and a lost packet delays everything after it.

Two Linux settings shorten that wait. Set them on the machine that sends the large bodies: the
agent's for downloads, the relay's for uploads.

```bash
# /etc/sysctl.d/90-microproxy-tunnel.conf, loaded with: sysctl --system
net.ipv4.tcp_notsent_lowat = 16384
net.ipv4.tcp_congestion_control = bbr
```

- **`tcp_notsent_lowat`** limits how much a connection may have waiting unsent in the kernel. The
  default is no limit. A change applies at once, to open connections too.
- **`tcp_congestion_control = bbr`** keeps sending at the rate the link delivers when packets are
  lost, where CUBIC, the usual default, slows down. The kernel needs BBR (the `tcp_bbr` module). It
  applies only to connections opened afterwards, so restart the agent to move its tunnels to it.
  Check with `sysctl net.ipv4.tcp_congestion_control`.

Both apply to every TCP connection in the same network namespace, not only to tunnels. BBR can take
more than its share of a link that it shares with CUBIC connections; that was not tested here, so
try it on your own link first.

**In containers.** The host's file does not set `tcp_notsent_lowat` in a container with a network of
its own: set it on the container (`docker run --sysctl net.ipv4.tcp_notsent_lowat=16384`). Such a
container takes the host's congestion control when it is created, so set BBR on the host, then
recreate the container.

Measured through a tunnel over a 100 Mbit/s link with a 50 ms round trip and 1% packet loss, with
one download and 50 small requests a second; medians of 10 runs each:

| Setting | 95th percentile of the small requests | Download |
|---|---|---|
| Neither (CUBIC) | 1.9 s | 2 Mbit/s |
| `tcp_notsent_lowat` | 0.43 s | 2 Mbit/s |
| BBR | 0.23 s | 83 Mbit/s |
| Both | 0.15 s | 83 Mbit/s |

Without the settings the runs vary widely, from 0.9 to 6 seconds. Without packet loss (3 runs each),
`tcp_notsent_lowat` cut the 95th percentile from 173 to 101 ms, and the download stayed at 95
Mbit/s. Faster links were not measured.

Smaller socket send buffers are no substitute: without loss, a limit of 256 KiB cut the download from
94 to 32 Mbit/s.

## Observability

A relay and an agent keep stats per backend under `reverse_tunnel.<backend>.*`, tagged
`microproxy_tunnel_backend` (see [Stats and metrics names](../reference/stats.md#socks-tunnels-and-websockets)).
They are not `tunnel.<backend>.*`: `tunnel.*` counts CONNECT and other byte tunnels, and its second
part is their kind.

| stat | on | meaning |
|---|---|---|
| `cx_active`, `cx_total` | relay, agent | tunnels open now, and opened |
| `rq_active`, `rq_total` | relay | streams open now on the backend's tunnels, and user requests (and `CONNECT`s) sent down them; a request sent again, on another agent or by the retry policy, counts again |
| `no_agent` | relay | user requests answered `503` with the `UH` flag because the backend had no agent, or only paused ones |
| `affinity_hit`, `affinity_miss` | relay | streams of requests with a hash ([Affinity](#affinity)) on the agent instance it fell to, or on another because that one had no room |
| `cx_overflow` | relay | upgrades refused `503` because the backend or the agent had as many tunnels as the relay allows ([Relay](#relay)) |
| `reconnects` | agent | tunnels opened again after an earlier one closed or failed |
| `inverting_proxy_polls_active`, `inverting_proxy_rq_waiting` | relay | for a backend of [inverting-proxy agents](#agents-of-googleinverting-proxy): their polls open now, and user requests that wait for one of them to take it |
| `inverting_proxy_rq_total`, `inverting_proxy_rq_expired` | relay | user requests those agents took, and those none took in time (`503`, `UO`) |
| `inverting_proxy_answers_refused` | relay | those agents' answers to a request that was not theirs, or over (`404`), or being answered already (`409`) |

Backends are bounded as clusters are: at most `--stats-max-clusters` (100 by default) have stats of
their own, and past that a new backend counts in `reverse_tunnel.other.*`, or with
`--stats-cluster-lru` takes the stats of the backend used least recently. The gauges are read
from the tunnels when the stats are shown.

The relay's admin listener lists the connected agents with `/tunnels` (`?format=json` for JSON),
by backend, oldest first: each agent's identity (for a token, its source and entry number, such
as `tunnel-tokens#1`; for a certificate, its subject), the address it connected from,
when it connected and its age in seconds, the streams open on its tunnel, the requests sent down
it, the [instance](#affinity) it named, and whether it is going away (it sent GOAWAY, or is
closing):

```
notebooks::tunnel-tokens#1::203.0.113.7:51234::age_seconds=3612.5::active_streams=2::requests=1840::instance=nb-1
notebooks::tunnel-tokens#2::198.51.100.4:40112::age_seconds=12.031::active_streams=0::requests=3::going_away
```

`/tunnels` lists inverting-proxy agents too, with `kind=inverting-proxy`: they are there while
they poll, and for 10 seconds after, and their active streams are the requests they have taken.
`/listeners` shows the tunnel port as `<name>_tunnel`, and the port of inverting-proxy agents as
`<name>_inverting_proxy`, and `/config_dump` shows the relay's
settings (`relay`: tunnel port and address, whether agents may use the user listener, path,
authenticator by class, agents' CAs, default backend, routes, declared backends, user authenticator
by class, per-backend access rules and hash policies, keepalive) or the
agent's (`agent`: relays, backend, instance, target, connections, backoff, outbound proxy, health check, user
forwarding, `Authorization` stripping, TCP ports and host), with tokens, the agent's client key and
proxy credentials `[redacted]`. See [Admin endpoints](../reference/admin-api.md).

The relay's [upstream resilience](upstream-resilience.md) stats for a backend are those of the
cluster `tunnel:<backend>` (for example `upstream_rq_pending_overflow` when its circuit breaker
refuses a request, `upstream_rq_retry` for its retries and resends), apart from
`reverse_tunnel.<backend>.*`.

## Configuration

Both relay and agent modes are configured with `--mode` and `--tunnel-*` flags on the command line,
or with equivalent `mode` and `tunnel_*` keys in a `--config` properties file. Flags override the
file's setting of the same name (and any `--tunnel-token*` flag replaces the file's token), while
keeping the file's other tunnel settings; switching `--mode` to the other role or to a non-tunnel
mode drops the file's tunnel settings. See [Reverse tunnels](../reference/cli.md#reverse-tunnels) in
the CLI reference and [Properties](../reference/properties.md) for every flag and key.

### Relay example

```bash
java -jar microproxy.jar --server --port 443 --listener-keystore relay.p12 \
    --mode relay --tunnel-port 8443 \
    --tunnel-tokens tunnel-tokens --tunnel-agent-ca agent-ca.pem \
    --tunnel-routes host-suffix:.relay.example.com \
    --tunnel-routes path-strip:/nb/=notebooks \
    --tunnel-backends docs,notebooks \
    --tunnel-user-auth users.txt \
    --tunnel-backend-access docs=public \
    --tunnel-backend-access notebooks=users:alice,bob
```

The equivalent properties file (`--config relay.properties`):

```properties
allow_local_only=false
port=443
listener_keystore=relay.p12
mode=relay
tunnel_port=8443
tunnel_tokens=tunnel-tokens
tunnel_agent_ca=agent-ca.pem
tunnel_routes=host-suffix:.relay.example.com, path-strip:/nb/=notebooks
tunnel_backends=docs,notebooks
tunnel_user_auth=users.txt
tunnel_backend_access=docs=public; notebooks=users:alice,bob
```

### Agent example

```bash
java -jar microproxy.jar --mode agent:https://relay.example.com:8443 \
    --tunnel-backend notebooks --tunnel-to http://localhost:8080 \
    --tunnel-connections 2 \
    --tunnel-client-cert agent.pem --tunnel-client-key agent.key \
    --tunnel-via http://proxy.corp:3128 --tunnel-no-proxy localhost,.corp \
    --tunnel-health-check /healthz,interval=5s,timeout=2s,unhealthy=3,healthy=2 \
    --tunnel-forward-user --tunnel-strip-authorization \
    --tunnel-tcp-ports 5432,22
```

The equivalent properties file (`--config agent.properties`):

```properties
mode=agent:https://relay.example.com:8443
tunnel_backend=notebooks
tunnel_to=http://localhost:8080
tunnel_connections=2
tunnel_client_cert=agent.pem
tunnel_client_key=agent.key
tunnel_via=http://proxy.corp:3128
tunnel_no_proxy=localhost,.corp
tunnel_health_check=/healthz,interval=5s,timeout=2s,unhealthy=3,healthy=2
tunnel_forward_user=true
tunnel_strip_authorization=true
tunnel_tcp_ports=5432,22
```

## Security

The relay and agent enforce these properties:

- **Credentials** travel only inside TLS. The relay refuses an upgrade without TLS, unless a flag
  meant for tests allows it.
- **Unauthenticated upgrades** get the request head timeout and a limit on attempts per address.
- **Users** reach only the backends that the relay's routing allows.
- **Agents** reach only their own backend, and the TCP ports allow-listed on them. Each tunnel
  belongs to one backend, so an agent cannot read another backend's traffic, unlike with
  inverting-proxy's standalone server, which authenticates no agent.
- **Requests from the relay** are served by the agent as reverse-mode requests, so a stream can
  never name another host ([The client never picks the
  server](reverse-proxy.md#reverse-proxy-mode)).

## Status by phase

- **Phase 1, tunnel core:** built. The upgrade handshake and the role swap, one backend, token
  authentication, the agent forwarding through reverse mode, and reconnects.

- **Phase 2, routing and several agents:** built. Routing by host, path and hook, several agents
  per backend, draining on agent shutdown and while the backend is unhealthy, stats and the admin
  listing.

- **Phase 3, authentication:** built. TLS client certificates, user identity forwarding,
  per-backend access rules, external authorization.

- **Phase 4, TCP:** built. TCP through the tunnel to allow-listed ports (see [TCP](#tcp)).

- **Phase 5, QUIC transport:** not planned. On a lossy link small requests were much faster over
  QUIC, but it took 3.65 times TCP's CPU per GB at full speed, and most of the gain can be had over
  TCP (see [Slow and lossy links](#slow-and-lossy-links)). The design and the measurements are in
  [pull request #396](https://github.com/mahmoudimus/MicroProxy/pull/396).

- **Phase 6, inverting-proxy compatibility:** built. The relay speaks inverting-proxy's agent
  protocol on a port of its own, authenticated, so its existing agents can serve a MicroProxy
  relay's backends (see [Agents of google/inverting-proxy](#agents-of-googleinverting-proxy)).
