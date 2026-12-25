# Reverse tunnels

Put a service online from a machine that accepts no inbound connections: an agent there dials out to your public relay.
Users call the relay, and it sends their requests back down the agent's connection. Relay and agent are both
MicroProxy. If MicroProxy can reach your service directly, use a [reverse proxy](reverse-proxy.md) instead.

## Start a relay and an agent

<a id="configuration"></a>
<a id="relay-example"></a>
<a id="agent-example"></a>

<div class="mp-tabs" markdown>

**Command line**

```bash
# On the relay, a public machine: users come in on port 443, agents on 8443
java -jar microproxy.jar --server --port 443 --listener-keystore relay.p12 \
    --mode relay --tunnel-port 8443 --tunnel-tokens tunnel-tokens \
    --tunnel-default-backend notebooks

# Next to your service
java -jar microproxy.jar --mode agent:https://relay.example.com:8443 \
    --tunnel-backend notebooks --tunnel-to http://localhost:8080 \
    --tunnel-token-file notebooks.token
```

**Java**

```java
// On the relay
SslContextSource tls = new KeyStoreSslContextSource(Path.of("relay.p12"), password);
MicroProxy.bootstrap()
        .withAddress(new InetSocketAddress(443))
        .withSslContextSource(tls)
        .withRelay(RelayOptions.builder()
                .tunnelPort(8443)
                .authenticator(TunnelTokens.fromFile(Path.of("tunnel-tokens")))
                .defaultBackend("notebooks")
                .build())
        .start();

// Next to your service
MicroProxy.bootstrap()
        .withAgent(AgentOptions.builder()
                .relay(URI.create("https://relay.example.com:8443"))
                .backend("notebooks")
                .target(ReverseProxyMode.parse("http://localhost:8080"))
                .token(() -> System.getenv("MICROPROXY_TUNNEL_TOKEN"))
                .build())
        .start();
```

</div>

`https://relay.example.com/` now shows what runs on `localhost:8080`. The commands need three files:

| File | What it holds |
|---|---|
| `relay.p12` | The relay's certificate and key. Use one from a public authority, so that the agent trusts it. |
| `tunnel-tokens` | A line `notebooks=<token>` for each backend. Make a token with `openssl rand -hex 32`. |
| `notebooks.token` | The same token, alone on its first line. It is read again for each tunnel. |

A **backend** is the name you give a service. It has 1 to 63 lowercase letters, digits and `-`, and starts with
a letter or a digit.

Without [access rules](#per-backend-user-access), anyone who can reach the relay can reach your service. The tunnel port
listens on the same addresses as the port for users: with `--server`, both are open to the network.

### Try it on one machine

No certificate is needed here. `--tunnel-allow-plaintext` (`allowPlaintextForTests` in Java) sends the token
in the clear, so use it only for tests:

```bash
java -jar microproxy.jar --port 9000 --mode relay --tunnel-port 9443 \
    --tunnel-tokens tunnel-tokens --tunnel-default-backend notebooks \
    --tunnel-allow-plaintext

java -jar microproxy.jar --mode agent:http://127.0.0.1:9443 \
    --tunnel-backend notebooks --tunnel-to http://localhost:8080 \
    --tunnel-token-file notebooks.token --tunnel-allow-plaintext
```

Then open `http://127.0.0.1:9000/`.

<details markdown>
<summary>Longer examples as properties files, and how files and flags combine</summary>

A relay with routes, client certificates and users (`--config relay.properties`):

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

An agent with a client certificate, an outbound proxy and a health check (`--config agent.properties`):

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

- Every key has a flag: `tunnel_port` is `--tunnel-port`. See the [flags](../reference/cli.md#reverse-tunnels) and the
  [properties](../reference/properties.md).
- A flag replaces the file's setting of the same name and keeps the others. Any `--tunnel-token*` flag replaces the file's
  token.
- A `--mode` of another kind drops the file's tunnel settings.

</details>

## Send requests to the right backend

<a id="routing"></a>

One relay can serve many backends. Routes are tried in order, and the first match wins. The rest goes to the default
backend, or gets a `502` without one.

<div class="mp-tabs" markdown>

**Command line**

```bash
--tunnel-routes host-suffix:.relay.example.com \
--tunnel-routes host:grafana.example.com=grafana \
--tunnel-routes path-strip:/nb/=notebooks
```

**Java**

```java
RelayOptions.builder()
        .route(RelayOptions.Route.hostSuffix(".relay.example.com"))
        .route(RelayOptions.Route.host("grafana.example.com", "grafana"))
        .route(RelayOptions.Route.pathPrefix("/nb/", "notebooks", true))
```

</div>

| To pick the backend by | Flag value | Java |
|---|---|---|
| the first label of the host: `notebooks.relay.example.com` | `host-suffix:.relay.example.com` | `Route.hostSuffix(suffix)` |
| one host | `host:<host>=<backend>` | `Route.host(host, backend)` |
| the start of the path | `path:<prefix>=<backend>` | `Route.pathPrefix(prefix, backend)` |
| the start of the path, which is then removed: `/nb/tree` becomes `/tree` | `path-strip:<prefix>=<backend>` | `Route.pathPrefix(prefix, backend, true)` |
| what a script or filter asks for | `flow` | `Route.flow()` |
| the header `MicroProxy-Backend`, or another | `header`, `header:<name>` | `Route.header()`, `Route.header(name)` |

### Let a script choose

With a `flow` route, a script names the backend. Users cannot ask for one this way:

```python
def on_request(req, ctx):
    if req.path.startswith("/ops/"):
        ctx.tunnel_backend = "grafana"
    return None
```

A Java filter calls `FlowContext.requestTunnelBackend`. A request without a choice goes on to the next route.

With a `header` route, the header decides, and **a user's own header counts too** unless you remove it first:

```python
def on_request(req, ctx):
    req.headers.remove("MicroProxy-Backend")   # the script alone decides
    if req.path.startswith("/ops/"):
        req.headers["MicroProxy-Backend"] = "grafana"
    return None
```

A relay with a `flow` or `header` route does not start with an [HTTP cache](caching.md). The cache cannot tell which backend an
answer came from.

### Which backends users reach

A route by host suffix, header or script can reach only a backend the relay knows. Any other name gets a `404`. The relay
knows a backend if:

- another route or the default backend names it;
- the token file has a token for it;
- `--tunnel-backends` (`RelayOptions.Builder.backends`) lists it. Use this for agents with client certificates;
- a flag for one backend names it, such as `--tunnel-backend-access` (`backend(name)` in Java);
- an agent is connected for it now.

<details markdown>
<summary>How hosts, paths and headers are matched, and the errors</summary>

- **Hosts** are compared in lower case, without the port or a final dot. A suffix takes one label only: `a.b.relay.example.com`
  does not match.
- **Paths** match by whole segments: `/nb/` and `/nb` both match `/nb` and `/nb/tree`, not `/nbx`.
- **Paths are normalized first:** `/nb/../admin` and `/nb/%2e%2e/admin` are `/admin`. The backend gets the path that was
  matched, with its query.
- **Escaped slashes** (`%2F`, `%5C`) stay as they are. If reading them as slashes would change the route, the request gets a
  `400` (flag `DPE`).
- **A header** without a value goes on to the next route. One with two backends gets a `400`.
- **Routing headers are removed** before the request goes to the agent. `MicroProxy-Backend` always is.
- **`ctx.tunnel_backend`** holds for one request, and `None` withdraws it. `authenticate` may set it too. In `on_response`
  it is the backend that was picked.
- **A bad name** from a script is answered `500`. In Java, `requestTunnelBackend` throws `IllegalArgumentException`,
  which closes the connection or resets the stream.
- **A cache** with host or path routes answers before routing, so fresh entries still work while no agent is connected.

</details>

## Control who connects

<a id="authentication"></a>

### Agents: tokens

Each token belongs to one backend. To change a token, add the new one to `tunnel-tokens`, restart the relay, move the
agents, then remove the old one:

```text
# backend=token
notebooks=3q2+7w8hY1vX0kQm
notebooks=Z9aF0cE4pL2sR7tU   # the next token, while agents move to it
grafana=mN5bV8cX1zL4kJ7h
```

Prefer `--tunnel-token-file` or `--tunnel-token-env` to `--tunnel-token`: other users of the machine can read a command
line. In Java, `TunnelTokens.fromEnv` reads the relay's tokens from a variable.

### Agents: client certificates

<a id="client-certificates"></a>

Agents can show a certificate instead of a token:

```bash
# Relay: the authority that signs your agents' certificates
--tunnel-port 8443 --tunnel-agent-ca agent-ca.pem --tunnel-backends notebooks

# Agent
--tunnel-client-cert agent.pem --tunnel-client-key agent.key
```

The certificate names its backend in a URI. With OpenSSL 3:

```sh
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
    -keyout agent.key -subj "/CN=agent-7" \
    -addext "subjectAltName=URI:urn:microproxy:backend:notebooks" \
    -addext "extendedKeyUsage=clientAuth" -out agent.csr
openssl x509 -req -in agent.csr -CA agent-ca.pem -CAkey agent-ca.key -CAcreateserial \
    -days 365 -copy_extensions copy -out agent.pem
```

- With `--tunnel-tokens` as well, the relay takes either. Without it, every agent needs a certificate.
- **Revocation is not checked.** Use short lifetimes.
- Certificates work only on the tunnel port, not on the [users' port](#agents-on-the-user-listener).

<details markdown>
<summary>Client certificates in Java, other names in a certificate, key stores, and your own check</summary>

```java
// Relay
RelayOptions.builder()
        .tunnelPort(8443)
        .tls(new KeyStoreSslContextSource(Path.of("relay.p12"), password))
        .agentTrust(List.of(agentCa))   // an X509Certificate
        .authenticator(TunnelAuthenticator.anyOf(
                TunnelTokens.fromFile(Path.of("tunnel-tokens")),
                CertificateTunnelAuthenticator.builder()
                        .dnsSuffix("agents.example.com").build()))
        .build();

// Agent
AgentOptions.builder()
        .relay(URI.create("https://relay.example.com:8443"))
        .backend("notebooks")
        .target(ReverseProxyMode.parse("http://localhost:8080"))
        .clientKeyMaterial(KeyMaterial.fromKeyStore(store, null, password))
        .build();
```

| Name in the certificate | Example | Counts |
|---|---|---|
| URI `urn:microproxy:backend:<name>` | `URI:urn:microproxy:backend:notebooks` | always |
| DNS name `<name>.<suffix>` | `DNS:notebooks.agents.example.com` | with `dnsSuffix(...)`, Java only; a wildcard names no backend |
| common name | `CN=notebooks` | with `matchCommonName(true)`, Java only |

- A certificate may name several backends. One that names only others gets a `403`.
- The TLS handshake checks the chain, the dates and, if the certificate has one, the extended key usage (`clientAuth`).
- `--tunnel-client-cert` also takes one PEM file with both parts, or a PKCS#12 or JKS key store. The password goes in
  `--tunnel-client-key-password`.
- With `agentTrust`, the relay's own `SslContextSource` must give its key (`getKeyMaterial`). `KeyStoreSslContextSource`
  and `SelfSignedSslContextSource` do. Others are refused at startup.
- `clientKeyMaterial` with `trust(...)` needs a context from `SslContexts` or `CertificateAuthority.clientContext()`. For
  another one, put the key in its key manager. A default replaced with `SSLContext.setDefault` counts as another one.
- `org.microproxy.tls.CertificateBuilder` makes such certificates in Java, with `addSubjectAltNameUri` and
  `extendedKeyUsage(false, true)`.
- Your own `TunnelAuthenticator` gets a `TunnelHello`: the backend, the `Authorization` field, the address and the TLS
  session.

</details>

### Users: who may open what

<a id="per-backend-user-access"></a>

Ask users for a password, and say who may open each backend:

<div class="mp-tabs" markdown>

**Command line**

```bash
--tunnel-user-auth users.txt \
--tunnel-backend-access docs=public \
--tunnel-backend-access notebooks=users:alice,bob
```

**Java**

```java
RelayOptions.builder()
        .userAuthenticator(OriginBasicAuthenticator.ofUsers("Relay",
                Map.of("alice", alicePassword, "bob", bobPassword)))
        .backend("docs").access(RelayOptions.Access.PUBLIC)
        .backend("notebooks").access(RelayOptions.Access.users(Set.of("alice", "bob")))
```

</div>

| Rule | Who gets in |
|---|---|
| `public` | everyone, without a password |
| `authenticated` (`Access.AUTHENTICATED`) | every user with a valid password |
| `users:alice,bob` | these users only; case matters |

With `--tunnel-user-auth`, a backend without a rule is `authenticated`. Without it, such a backend is `public`.

`users.txt` has a `user:password` line for each user. A missing or wrong password gets a `401`, and a user who is not
listed a `403`. Neither reaches the agent. Every request is checked.

<details markdown>
<summary>Other ways to authenticate users, and what cannot be combined</summary>

- `userAuthenticator` takes any `ProxyAuthenticator`, also a `(user, password) -> ...` lambda. It runs after routing, so it
  can read `FlowContext.tunnelBackend()`. For Bearer tokens, answer with `AuthResult.reject(HttpResponse)`.
- A script's `authenticate(req, ctx)` works too: pass the `ScriptedProxy` to `userAuthenticator`. `ctx.user` is read-only.
- Without `userAuthenticator`, a `clientToProxyRequest` filter may name the user with `ClientDetails.setUserName(...)`. The
  access rules then use that name.
- `withProxyAuthenticator` checks users before routing, for every backend, and answers `407`. It cannot be combined with
  `userAuthenticator` or access rules.
- A relay with a `userAuthenticator` or a backend that is not public does not start with an HTTP cache, which would answer
  before the check.
- A `403` is logged with the user in `%MP_USER%`, flag `UAEX` and details `access_denied`.
- Lines of `users.txt` that are blank or start with `#` are skipped. The file is UTF-8.

</details>

### Tell the backend who the user is

<a id="user-identity"></a>

```bash
# On the agent
--tunnel-forward-user --tunnel-strip-authorization
```

| Flag | Java | What it does |
|---|---|---|
| `--tunnel-forward-user` | `forwardUser(true)` | Your service gets the user's name in `MicroProxy-User`. Without it, the agent removes the field. |
| `--tunnel-strip-authorization` | `stripAuthorization(true)` | Your service does not get the password that users give the relay. Without it, `Authorization` is passed on. |

The relay removes any `MicroProxy-User` a user sends, and sets its own.

- **Take `MicroProxy-User` only from the agent.** Anyone else who can reach your service can send the field too.
- **Mark answers that depend on the user** `Cache-Control: private` or `no-store`, as for any shared cache. The caches of
  the relay and the agent keep no answer to a request with `MicroProxy-User`, unless it is marked `public` or `s-maxage`.
- **A [mirror](mirroring.md) on the relay gets `MicroProxy-User` and `Authorization` too.** Keep its target on a trusted
  network, or leave sensitive requests out with `RequestMirror.Builder.when(...)` or `req.mirror = False`.

<details markdown>
<summary>Where the name comes from, and which spellings are removed</summary>

- The name is `ClientDetails.getUserName()`: what the authenticator accepted, or what a filter set for this one request. A
  name never carries over to the next request or another stream.
- The relay removes the user's field in any case, every copy, in trailers, and as `MicroProxy_User`, which some servers read
  as the same variable (`HTTP_MICROPROXY_USER`).
- A filter cannot change the field in `proxyToServerRequest`. The relay sets it again afterwards.
- A name outside ASCII (`José`) goes as UTF-8. One with control characters, or with spaces at either
  end, is not sent: your service sees a request without a user, and the relay logs a warning once for the name.
- The agent keeps the field only on requests from a tunnel, never on those from its own listener, and never in trailers.
- `Authorization` is removed before the agent's filters run, in trailers too. A filter may set another for the backend.

</details>

### Security

- **Agents' credentials** travel only inside TLS. Without it, neither side starts, unless a flag meant for tests allows it.
- **The agent checks the relay's certificate** before it sends its token.
- **Unauthenticated connections** to the tunnel port have a time limit and a limit on attempts per address.
- **An agent** gets requests for its own backend only.
- **The relay** can make an agent call only its target, and the [TCP ports](#tcp) you list there. No request can name another
  host.

## Keep it running

### Several agents and draining

Start more agents for the same backend, with the same command. Each request goes to the tunnel with the fewest open
requests.

| When | What users see |
|---|---|
| an agent is stopped | Nothing: running requests finish, new ones go to the other agents. |
| an agent dies | Its running requests get a `502` or are cut. They are not sent again, as the agent may have acted on them. |
| no agent is left | `503` with flag `UH`. |

**Check your service's health.** An agent whose service fails the check takes no new requests until it passes again:

```bash
--tunnel-health-check /healthz                                        # the defaults
--tunnel-health-check /healthz,interval=5s,timeout=2s,unhealthy=3,healthy=2   # the same
```

In Java: `.healthCheck("/healthz", Duration.ofSeconds(5), Duration.ofSeconds(2), 3, 2)`.

**Name several relays** to survive the loss of one: `--mode agent:https://a.example.com:8443,https://b.example.com:8443`.
`--tunnel-connections` says how many tunnels an agent keeps, spread over its relays (2 unless set, at most 64). Lost
tunnels are dialed again, forever.

<details markdown>
<summary>What the health check sends, and how tunnels move between relays</summary>

- The check is a `GET` that takes the same way as the agent's own requests: chained proxies, resolver, PROXY header, HTTP/2
  and TLS settings. It skips filters, stats, access logs and circuit breakers.
- Only a `2xx` in time passes. A service counts as healthy at first. Changes are logged.
- An unhealthy agent keeps its tunnels and tells the relay it takes no requests (`SETTINGS_MAX_CONCURRENT_STREAMS` 0). A
  request that crossed with that goes to another agent. `off` turns a config file's check off.
- Give an agent at least as many tunnels as relays. With fewer, the later relays get tunnels only while earlier ones are
  down.
- When a relay is down, its tunnels go to the next one in the list. They move back when it answers again.
- The wait between dials is random, up to 1 second at first and 30 at most. `backoff` changes it (`RetryBackoff`). A tunnel
  that stays open for 10 seconds resets it.
- Refusals are logged as warnings. A `401` or `403` has a hint about the token.
- `stop()`, `drain(...)` and `/drain_listeners?graceful` let requests finish within `withDrainTime` (10 seconds).
  `abort()` does not wait. A plain `/drain_listeners` on an agent only stops new tunnels.
- A relay that drains takes no new agents. When it stops, it closes the open tunnels once the drain time is over.

</details>

### Keep a user on one agent

<a id="affinity"></a>

If your service keeps sessions in memory, send the same user to the same agent:

```bash
# On the relay
--tunnel-hash-policy 'notebooks=cookie=nb-affinity;ttl_ms=86400000'

# On each agent: a stable name of its own
--tunnel-instance nb-1
```

The relay sets the cookie itself. The other policies are `header=<name>`, `source_ip` and `query_parameter=<name>`, as in
[Balancing by hash](reverse-proxy.md#balancing-by-hash). In Java, use `backend(name).hashPolicies(policies)` and
`instance(id)`.

This is best effort. A request goes to another agent when its own is away or full, and some users move when agents come and
go.

<details markdown>
<summary>How agents are told apart, cookies, and WebSockets</summary>

- Repeat the flag for several policies, in order. `;terminal` ends the list at a policy that found a value. Only one may set a
  cookie (`ttl_ms`), and `;path=<path>` limits it. In `tunnel_hash_policy`, separate entries with spaces.
- The relay uses a hash ring with 160 points for each agent. Users of agents that stay do not move between them.
- An instance name has 1 to 64 letters, digits or ``!#$%&'*+-.^_`|~``. With it, all of an agent's tunnels are one member, also
  after a restart. Without it, each tunnel is a member, and its users move when it reconnects.
- Agents with different credentials never share a member, whatever they name themselves.
- The cookie is `HttpOnly`, and `Secure` if the client uses https, to the relay or to a trusted hop before it. The relay leaves it out if the response sets that cookie itself.
- A `CONNECT`, or a WebSocket over HTTP/2 or HTTP/3, follows the hash but never gets a cookie.
- A request without a value to hash goes to the tunnel with the fewest open requests.

</details>

### Limits

<a id="limits-and-upstream-resilience"></a>

Limits on users work as on any [reverse proxy](reverse-proxy.md): [rate limits](rate-limiting.md),
[external authorization](external-authorization.md), the [overload manager](overload-manager.md) and connection limits.
[Circuit breakers and retries](upstream-resilience.md) work per backend.

To limit agents:

| Flag | Java | Limits | Default |
|---|---|---|---|
| `--tunnel-max-tunnels [<backend>=]<n>` | `maxTunnelsPerBackend`, `backend(name).maxTunnels(n)` | tunnels of a backend | none; 1024 with a hash policy |
| `--tunnel-max-tunnels-per-agent <n>` | `maxTunnelsPerAgent` | tunnels of one credential, over all its backends | none |
| | `maxUpgradeAttemptsPerAddress` | failed attempts per address and minute; also attempts at once | 10 |

Agents that share a token share the per-agent limit.

<details markdown>
<summary>How circuit breakers, retries and the limits on agents count</summary>

**Circuit breakers and retries**

- A backend is a cluster named `tunnel:<backend>`. It takes the `default` thresholds, as an entry of its own needs a
  `host:port`.
- A request that waits for a tunnel counts in `max_pending_requests`, one in progress in `max_requests`. A `CONNECT` counts
  for as long as it is open. Over either, the answer is a `503` with flag `UO`.
- A retry goes to whichever agent then has the fewest requests, within `max_retries` or the retry budget.
- `max_connections`, `upstream_max_requests_per_connection` and `upstream_max_connection_duration` do not apply to tunnels.
  [Outlier detection](upstream-resilience.md#outlier-detection) never ejects a backend.

**Agents**

- A tunnel limit is from 1 to 16384. An agent over it gets a `503` and tries again later. That is not a failed attempt.
- A refused, malformed or late attempt and a failed TLS handshake count as failed. After ten in a minute, the address gets
  `429` until the minute is over. Attempts that succeed do not count.
- The ten attempts at once are for connections without a tunnel yet. More are closed before TLS.
- An IPv6 address counts for its `/64`. The relay tracks up to 16,384 addresses.
- An attempt must finish within `withRequestHeadTimeout` (30 seconds), TLS included.
- The tunnel port is outside the users' connection limits and the overload manager's connection actions. Activity trackers and
  the [frame interceptor](frame-interception.md) do not see it.

**Tunnels are never closed for being old or idle**

- The relay pings each agent every 20 seconds (`keepaliveInterval`) and closes the tunnel without an answer in 10
  (`pingAckTimeout`). Keep the interval below the relay's idle timeout and well above 100 ms: agents count pings
  (`Http2Options.maxPings`).
- An agent pings a relay that was silent for 30 seconds, and dials again after 10 more.
- An idle tunnel also ends after the agent's `withIdleConnectionTimeout` (70 seconds) without a frame. Pings count as frames.
- `max_requests_per_connection`, `max_connection_duration`, `disable_http_keepalive` and `reduce_timeouts` on an agent apply to
  its own listener, not to tunnels. Limits per request apply to both.
- The agent's `maxConcurrentStreams` ([HTTP/2 limits](http2.md#limits)) says how many requests one tunnel takes at a time.
  `maxRapidResets`, `maxResets` and `maxEmptyFrames` ignore what the relay's users cause.

</details>

### When a request fails

<a id="user-requests"></a>

| What happened | Answer |
|---|---|
| no route matches | `502`, flag `NR` |
| the route names a backend the relay does not know | `404`, flag `NR`, details `proxy_failure:unknown_backend` |
| no agent is connected, or all are unhealthy | `503`, flag `UH`, details `proxy_failure:no_tunnel_agent` |
| all agents are full, and none had room within the connect timeout | `503`, flag `UO` |
| the tunnel broke before the response | `502` |
| the tunnel broke during the response | the user's connection is reset |

<details markdown>
<summary>Requests that are sent again, and what reaches your service</summary>

- A request the agent did not process is sent once more, to another agent if there is one. This is the case after
  `REFUSED_STREAM`, or a `GOAWAY` below it.
- The relay keeps 64 KiB of a body for that. A longer body, or one that is still arriving, gets a `502`.
- The wait for a free agent is `withConnectTimeout`, at least one second.
- Your service gets the path only, with the target's host in `Host`, as from any [reverse proxy](reverse-proxy.md#reverse-proxy-mode).
  A user's full URL (`GET http://other.example/`) goes down the tunnel too: the relay never connects to the host in it.
- A request without a host gets the backend's name as its host on the way to the agent.
- A WebSocket gets a `502` if the agent does not announce `SETTINGS_ENABLE_CONNECT_PROTOCOL`. MicroProxy's agent does.
- `withManInTheMiddle` and `withConnectUdp` do nothing on a relay, which logs a warning.

</details>

### Watch it

<a id="observability"></a>

The relay's [admin interface](../observability/admin.md) lists its agents at `/tunnels`, or `/tunnels?format=json`:

```text
notebooks::tunnel-tokens#1::203.0.113.7:51234::age_seconds=3612.5::active_streams=2::requests=1840::instance=nb-1
notebooks::tunnel-tokens#2::198.51.100.4:40112::age_seconds=12.031::active_streams=0::requests=3::going_away
```

`tunnel-tokens#2` is the second entry of the token file. For a certificate, its subject is shown.

In [access logs](../reference/access-log-format.md), `%MP_TUNNEL_BACKEND%` is the backend and `%MP_TUNNEL_AGENT%` the agent.
Filters read `FlowContext.tunnelBackend()` and `FlowContext.tunnelAgent()`.

The [stats](../reference/stats.md#socks-tunnels-and-websockets) are named `reverse_tunnel.<backend>.<stat>`:

| Stat | On | Counts |
|---|---|---|
| `cx_active`, `cx_total` | both | tunnels open now, and opened |
| `rq_active`, `rq_total` | relay | requests in progress, and sent to agents; one sent again counts again |
| `no_agent` | relay | requests answered `503` because no agent could take them |
| `reconnects` | agent | tunnels opened again |
| `cx_overflow` | relay | agents refused by a tunnel limit |
| `affinity_hit`, `affinity_miss` | relay | requests that went to [their agent](#affinity), or to another |

<details markdown>
<summary>Stats of inverting-proxy agents, the limit on backends, and other admin pages</summary>

| Stat, on the relay | Counts, for [inverting-proxy agents](#agents-of-googleinverting-proxy) |
|---|---|
| `inverting_proxy_polls_active`, `inverting_proxy_rq_waiting` | their open polls, and requests waiting for one |
| `inverting_proxy_rq_total`, `inverting_proxy_rq_expired` | requests they took, and requests none took in time |
| `inverting_proxy_answers_refused` | answers to a request that was not theirs, was over (`404`) or already had an answer (`409`) |

- The Prometheus tag is `microproxy_tunnel_backend`.
- `--stats-max-clusters` (100) backends have their own stats. Later ones count as `reverse_tunnel.other.*`, or replace the least
  used with `--stats-cluster-lru`.
- `tunnel.*` counts `CONNECT` and other byte tunnels, not these. Circuit breakers and retries count under the cluster
  `tunnel:<backend>`, such as `upstream_rq_retry` and `upstream_rq_pending_overflow`.
- On an agent, `%MP_TUNNEL_AGENT%` is `tunnel-<n>@<relay URI>`, as it does not know the relay's name for it.
- `/listeners` shows the ports as `<name>_tunnel` and `<name>_inverting_proxy`. `/config_dump` shows all settings, with tokens,
  keys and proxy passwords `[redacted]`.
- Inverting-proxy agents are in `/tunnels` with `kind=inverting-proxy`, until 10 seconds after their last poll.

</details>

## Reach the relay from a closed network

<a id="agent"></a>

**Through an HTTP proxy.** Give the agent the proxy it must use to get out:

```bash
--tunnel-via http://agent:secret@proxy.corp:3128 --tunnel-no-proxy localhost,.corp
```

`--tunnel-via env` reads `HTTPS_PROXY` and `NO_PROXY` instead. The proxy sees neither the token nor the requests, as the TLS to
the relay runs through it. In Java: `via(uri)`, `noProxy(NoProxyRules.parse("localhost,.corp"))`, `viaEnvironment()`.

**On port 443 only.** Let agents use the [users' port](#agents-on-the-user-listener).

**HTTP/2 only.** Some networks pass nothing else: see [Over HTTP/2](#over-http2).

<details markdown>
<summary>Proxy details, the agent's TLS, its own listener, and what it cannot start with</summary>

**Proxy**

- An `https://` proxy works too, checked with the JVM's trust or `viaTrust(SSLContext)`. SOCKS and HTTP/2 proxies do not.
- Ports default to 80 and 443. Escape special characters in the user name and password with percent signs.
- `env` reads `https_proxy`, `HTTPS_PROXY`, `no_proxy` and `NO_PROXY` once, at startup. It ignores `http_proxy` and
  `ALL_PROXY`. `off` clears a config file's proxy.
- A refusal, such as `407`, is logged as a warning, and the agent tries again. The proxy must answer within
  `withTlsHandshakeTimeout` (10 seconds).
- `--upstream-proxy` and `withChainProxyManager` are for the way to your service, not to the relay.

**TLS and address**

- `trust(SSLContext)` makes the agent trust a private authority. The certificate must be valid for the host in the relay's
  address.
- A path in the relay's address replaces `/.well-known/microproxy-tunnel`. Set the same with `--tunnel-path`
  (`RelayOptions.tunnelPath`) on the relay.
- In Java, the token supplier is asked for each tunnel. A token that is not a valid bearer token is logged and not sent.

**The agent as a proxy**

- Its filters, scripts, cache, recordings and access logs work as on any reverse proxy. The client they see is the relay.
- Its cache takes the relay's word on the user's [address, scheme and host](../security.md#what-your-servers-are-told), as a
  reverse proxy's cache [takes its own](caching.md#behind-a-load-balancer). With `--forwarded-headers keep` on the relay they are
  the user's word, and such requests pass the cache by. Update the relay before its agents: one before 0.13 does not remove
  a user's `MicroProxy-Forwarded`, in which it would say so.
- It speaks HTTP/2 to an `https://` target that offers it, so gRPC works. `withHttp2Upstream(false)` turns that off. For a
  cleartext gRPC server, use an `h2c://` target, which needs it on.
- It also listens on `127.0.0.1`, on a free port unless you set one, for local checks. That listener speaks only cleartext
  HTTP/2 (h2c). `/live` and `/ready` of the [admin interface](../observability/admin.md) work.
- It does not start with `withSslContextSource`, with `withAcceptProxyProtocol`, or with `_` in the backend's name.

</details>

### Agents on the user listener

Agents can share the users' port, so the relay needs only one:

```bash
java -jar microproxy.jar --server --port 443 --listener-keystore relay.p12 \
    --mode relay --tunnel-same-listener --tunnel-tokens tunnel-tokens \
    --tunnel-default-backend notebooks
```

Agents then dial `agent:https://relay.example.com`. In Java, call `sameListener(true)`.

- Agents need a token here. Client certificates do not count on this port.
- Filters, scripts, trackers and logs never see an agent's token.
- Until it is accepted, an agent counts in the users' [connection limits](../security.md#client-connection-limits). If the
  relay runs near them, give agents a port of their own.

<details markdown>
<summary>Reserved paths, draining, and tunnels beside users' requests on one HTTP/2 connection</summary>

- Any request with `Upgrade: microproxy-tunnel/1` is an agent's, whatever its path. At a wrong path it gets a `404`, and is
  never passed on with its token.
- Any other request for the tunnel path gets a `404` (flag `NR`, details `tunnel_path`). Paths below it are the users'.
- The port needs TLS (`withSslContextSource`), even if the tunnel port has its own (`RelayOptions.tls`). A port that speaks
  only h2c does not work.
- Attempts count with those on the tunnel port. `withRequestHeadTimeout` limits the head, then the authenticator.
- A tunnel gives back its slot in `global_downstream_max_connections` and `max_connections_per_client`, and takes one of the
  [agents' own](../security.md#client-connection-limits), as on the tunnel port. Without one the agent gets a `503`, as it
  does while the relay drains.
- A tunnel over HTTP/2 may share its connection with users' requests, and the connection keeps its slot. At the end of its
  lifetime (`withMaxConnectionDuration`) or in a drain, users' requests are cut after `withDrainTimeout`. The connection
  closes when its last tunnel ends.
- Such a tunnel gets a window of `Http2Options.connectionWindowSize`, for up to 16 tunnels per connection. The relay may hold
  that much unread data for each.
- An HTTP/2 connection with too many refused attempts gets `GOAWAY`. The [frame interceptor](frame-interception.md) does not see
  tunnel streams.

</details>

### Over HTTP/2

`--tunnel-http2` (`http2(true)`) makes the agent offer HTTP/2 to the relay. The relay needs no setting. If the relay chooses
HTTP/1.1, the agent uses that. Leave it off unless you need it: HTTP/1.1 passes through more proxies and load balancers.

If the log says that the relay lacks `SETTINGS_ENABLE_CONNECT_PROTOCOL`, something between the two ends the TLS, or the relay is
too old.

## TCP

Reach a database, SSH or another TCP service beside your backend. List the ports on the agent; no other port can be opened:

```bash
java -jar microproxy.jar --mode agent:https://relay.example.com:8443 \
    --tunnel-backend db --tunnel-to http://localhost:8080 \
    --tunnel-token-file db.token --tunnel-tcp-ports 5432,22
```

Users connect with any client that supports an HTTP proxy with `CONNECT`. The relay is the proxy, and
`db.relay.example.com:5432` the destination. For that name, the relay needs the `host-suffix` route. Routes
by path do not apply.

Routing, access rules and limits apply as to any request. For a backend with access rules, the client must send the password in
`Authorization`, not in `Proxy-Authorization`.

In Java, use `tcpPorts(Set.of(5432, 22))`. The ports are opened on the target's host (`localhost` here). `tcpHost("10.0.0.5")`
names another; there is no flag for it.

| What happened | Answer |
|---|---|
| the port is not listed, or the request names another host | `403` |
| nothing listens on the port | `502` |
| no agent, unknown backend or no route | as for [any request](#user-requests) |

<details markdown>
<summary>Hooks, tracing, and how the host is compared</summary>

- The relay routes by the host the `CONNECT` names, not by its `Host` field. It sends the agent `<backend>:<port>`, and the
  agent puts its own host there before its filters run.
- The agent compares hosts as text, ignoring case. With `localhost`, neither `127.0.0.1` nor `[::1]` matches. An IPv6 host
  matches only as written in `tcpHost`.
- [TCP hooks](tcp-hooks.md) (`withTcpInterceptor`) see the bytes on both sides. On the agent, a refusal has details
  `tunnel_tcp_refused`.
- One side can end its output while the other goes on.
- With [tracing](../observability/opentelemetry.md), one trace covers user, relay, agent and server. No other field of the user's
  `CONNECT` reaches the agent.
- A `CONNECT` the agent did not process is tried once more, then gets a `502`.
- An agent's own listener refuses every `CONNECT` with `400`.

</details>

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

## Agents of google/inverting-proxy

Already running agents of [google/inverting-proxy](https://github.com/google/inverting-proxy)? A relay takes them unchanged, on a
port of their own. Prefer MicroProxy's agent where you can: **with theirs, a response that breaks off in the middle looks
complete.** Neither the relay nor the user can tell that part of it is missing.

```bash
# On the relay, besides its other flags
--tunnel-inverting-proxy-port 8444 --tunnel-inverting-proxy-backends docs

# Next to the service; the URL must end in /
inverting-proxy-agent -proxy=https://relay.example.com:8444/ \
    -backend=docs -host=localhost:8080
```

- **Backends** listed here are served by these agents only. They take routes and access rules, but no hash policy.
- **WebSockets, `CONNECT` and TCP ports** do not work (`501`).
- **Long downloads and streams** end after 60 seconds, unless you raise the agent's `-request-forwarding-timeout`.
- **When a user leaves**, the service still finishes the request.

<details markdown>
<summary>Tokens for these agents, Java, errors and limits</summary>

```java
RelayOptions.builder()
        .authenticator(TunnelTokens.fromFile(Path.of("tunnel-tokens")))
        .route(RelayOptions.Route.host("docs.example.com", "docs"))
        .invertingProxy(InvertingProxyOptions.builder()
                .port(8444).backends(List.of("docs")).build())
        .build();
```

- **Tokens.** The agent sends an access token of the Google account it finds. To send one from `tunnel-tokens`, give it a home
  directory with two files. `.config/gcloud/properties` names an account, and `.config/gcloud/credentials` has its
  `access_token`.
- **Real Google credentials** need a `TunnelAuthenticator` of your own. It is asked on every call. It must return the same
  `agentId` (in its `TunnelPrincipal`) for an agent each time, also after a new token. Otherwise the agent's answers get a `404`.
- **A path** in the `-proxy` URL goes in `--tunnel-inverting-proxy-path`.
- **User names.** `-forward-user-id` sends the user's name as `X-Inverting-Proxy-User-ID`. The relay removes such fields from
  users' requests.
- **Limits.** `InvertingProxyOptions` limits polls (`maxPolls`, `maxPollsPerAgent`, `pollTimeout`) and waiting requests
  (`maxWaitingRequests`).
- These requests are never sent again, whatever the [retry policy](upstream-resilience.md#retry-policy) says.

| What happened | Status, [flag](../reference/response-flags.md) |
|---|---|
| no agent has polled in the last 10 seconds | `503`, `UH` |
| no agent took the request within the connect timeout, or 100 wait already | `503`, `UO` |
| the agent took it but never answered | `504`, `UT` |
| the agent's call ended before it had the whole request | `502`, `UC` |
| the agent answered with a `1xx` status | `502`, details `inverting_proxy_interim_response` |
| the answer has no body length, or several | `502`, details `inverting_proxy_response_framing` |
| the agent's connection ended during the response | the response is cut |

</details>

## How it works

<a id="protocol"></a>
<a id="relay"></a>
<a id="status-by-phase"></a>

The agent opens TLS to the relay, shows its credential and asks to switch protocols. The connection then carries HTTP/2 with the
roles swapped: the relay sends each user request as a stream, and the agent answers it. Bodies stream both ways, and gRPC and
WebSockets work.

<details markdown>
<summary>The wire protocol, for writing an agent or reading a packet capture</summary>

The agent sends one request, then waits for the answer before it sends anything else:

```http
GET /.well-known/microproxy-tunnel HTTP/1.1
Host: relay.example.com
Connection: Upgrade
Upgrade: microproxy-tunnel/1
Authorization: Bearer <token>
MicroProxy-Backend: notebooks
MicroProxy-Agent-Instance: nb-1
```

The last field is optional: 1 to 64 token characters, once.

The relay answers `101 Switching Protocols` with the same `Connection` and `Upgrade` fields. Its HTTP/2 preface may follow in the
same packet. The agent then sends its HTTP/2 `SETTINGS`. Any other status is a refusal, and the relay closes the connection:

| Status | When |
|---|---|
| `400` | the request is malformed |
| `401` | the credential is missing or wrong, which includes a token of another backend |
| `403` | the certificate, or your own authenticator, names another backend, or only inverting-proxy agents may serve it |
| `404` | the path is not the relay's |
| `405`, `426` | the method is not `GET`; the upgrade fields are missing |
| `429` | too many attempts from this address |
| `431` | the head is too long |
| `503` | the relay is stopping, or a tunnel limit is reached |

Over HTTP/2, the agent sends an extended `CONNECT` instead, after the relay's `SETTINGS` with
`SETTINGS_ENABLE_CONNECT_PROTOCOL` 1:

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

- The relay answers `:status 200` and leaves the stream open. The stream's data is then HTTP/2 with the roles swapped. Its end or
  reset ends the tunnel.
- Refusals use the statuses above, without `405` and `426`. The connection stays open. Data before the answer, or another
  version, is a `400`.
- `microproxy-agent-instance` is optional here too.
- `withTlsHandshakeTimeout` bounds the whole exchange.

A tunnel over QUIC was measured and is not planned: see
[pull request #396](https://github.com/mahmoudimus/MicroProxy/pull/396).

</details>
