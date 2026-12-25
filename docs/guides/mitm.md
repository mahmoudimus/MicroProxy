# Open HTTPS (MITM)

MicroProxy can open HTTPS, so that your filters, scripts and logs see the requests inside. By default it passes HTTPS
through closed. To open it, the proxy shows clients a certificate from its own authority (CA), so clients must trust
that CA.

<a id="turning-interception-on"></a>

## Turn it on

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --port 8080 --mitm
```

**Java**

```java
CertificateAuthority ca = CertificateAuthority.loadOrCreate(
        Path.of("microproxy-ca.p12"), "microproxy".toCharArray(), "MicroProxy CA");
ca.writeCertificatePem(Path.of("microproxy-ca.pem"));      // for clients to trust

MicroProxy.bootstrap()
        .withPort(8080)
        .withManInTheMiddle(new CertificateAuthorityMitmManager(ca))
        .start();
```

</div>

The first start creates the CA: its key in `microproxy-ca.p12`, its certificate in `microproxy-ca.pem`. Add the `.pem`
file to your clients' trust stores, or name it:

```bash
curl -x http://127.0.0.1:8080 --cacert microproxy-ca.pem https://example.com/
```

| Flag | What it does |
|---|---|
| `--mitm` | opens HTTPS |
| `--mitm-ca <file.p12>` | keeps the CA in this file; the certificate goes next to it, as `<name>.pem` |
| `--mitm-ca-password <pw>` | the file's password; `microproxy` if you set none |
| `--mitm-ca-password-file <file>` | the same, from the first line of a file, which keeps it out of the process list |
| `--mitm-trust-all` | does not check servers' certificates, with `--mitm` |

**Protect the CA.** Whoever has its key can pose as any site to every client that trusts it. Install the certificate only
on clients you control. The default password is public, so what protects the key is who can read its file:

- The proxy creates the `.p12` file for its own user only (mode `600`).
- It refuses to start with one that other users can read or change, or that belongs to somebody else. `chmod 600` it. If
  others could read it on a shared machine, make a new CA.
- Start the proxy in a folder that only you can write to, or name one with `--mitm-ca`.

**Use `--mitm-trust-all` only for tests.** With it, anyone between the proxy and the server can pose as the server.

<a id="ca-and-leaf-key-type"></a>

**Is your CA an old one, with a P-256 key?** Chrome distrusts such CAs from 2027-03-15. Delete the `.p12` and `.pem`
files and start again to get a P-384 one. Then install the new certificate in your clients and remove the old.

<details markdown>
<summary>Keys, curves and certificates</summary>

- New CAs and the certificates they issue use EC P-384 keys, with ECDSA-SHA384. An existing P-256 CA keeps working, with
  ECDSA-SHA256.
- Each host gets its own certificate when first visited. Its names are copied from the server's.
- `CertificateAuthority.generate(commonName)` makes a CA in memory only.
- **In a Kubernetes secret** the files have mode `0644` unless you say otherwise, which is refused. Set
  `defaultMode: 0440` on the volume and `fsGroup` on the pod. A file of root's may be readable by its group.
- If the `.pem` next to it is there and right, nothing is written, so both can be on a read-only volume.
- In a folder where every user can write (without the sticky bit of `/tmp`), somebody could swap the file between the
  check and its use. The proxy logs a warning.
- Only the owner and the mode are judged, not access control lists.
- `CertificateAuthority.load` and `loadOrCreate` refuse the same files, with an `IOException`.
- Where files have no POSIX modes (Windows), the proxy cannot check them and logs a warning.
- For the other private keys it reads (`--listener-keystore`, `--tunnel-client-cert`, `--tunnel-client-key`) it logs a
  warning when others can read the file.
- P-256 is offered last for key exchange, as [curl does](https://github.com/curl/curl/pull/24326), for TLS over TCP and
  for QUIC (`TlsConfig`: X25519, P-384, P-256). Over TCP the JDK's other groups keep their order
  (`org.microproxy.tls.NamedGroups`). Browser profiles keep the browser's order.
- Only the JDK is needed: certificates are built by `org.microproxy.tls.CertificateBuilder`.

</details>

## Trust a server with a private CA

The proxy checks servers against the JDK's trust store. To add your own CA, or to present a client certificate, give the
manager another `SSLContext`:

```java
X509Certificate root = (X509Certificate) CertificateFactory.getInstance("X.509")
        .generateCertificate(Files.newInputStream(Path.of("private-ca.pem")));

MicroProxy.bootstrap()
        .withManInTheMiddle(new CertificateAuthorityMitmManager(
                ca, SslContexts.systemDefaultPlus(root)))
        .start();
```

| `SslContexts` | Trusts |
|---|---|
| `systemDefaultPlus(certs...)` | the JDK's CAs and yours |
| `trusting(certs...)` | only yours |
| `withKey(key, chain, trustManagers)` | what `trustManagers` accept, or the JDK's CAs if `null`; shows servers a client certificate |
| `trustAll()` | every server, for tests: the same as `--mitm-trust-all` |

<a id="ignoring-and-allowing-hosts"></a>

## Leave some sites closed

Banks and apps that pin certificates should stay closed. Give patterns for them, or for the only sites to open:

<div class="mp-tabs" markdown>

**Command line**

```bash
java -jar microproxy.jar --mitm --ignore-hosts '^(.+\.)?bank\.example:443$'
```

**Java**

```java
MicroProxy.bootstrap()
        .withManInTheMiddle(new CertificateAuthorityMitmManager(ca))
        .withIgnoreHosts("^(.+\\.)?bank\\.example:443$")
        .start();
```

</div>

| To | Command line, repeatable | Property | Java |
|---|---|---|---|
| leave these closed | `--ignore-hosts <regex>` | `ignore_hosts` | `withIgnoreHosts(...)` |
| open only these | `--allow-hosts <regex>` | `allow_hosts` | `withAllowHosts(...)` |

A pattern is a regular expression, looked for anywhere in `host:port`, in any case. Anchor it, or it finds more than you
mean:

| Pattern | Finds |
|---|---|
| `example\.com` | `example.com:443`, `www.example.com:443`, and also `example.com.evil.test:443` |
| `^(.+\.)?example\.com:443$` | `example.com` and its subdomains, on port 443 |
| `^10\.` | addresses that start with `10.`, and also `10.evil.test:443` |

The proxy warns at start about an ignore pattern that finds servers which others can name.

Both the `CONNECT` target and the server name the client sends (SNI) are checked, without a final dot: `example.com.` is
`example.com`. Ignore patterns win over allow patterns. Plain HTTP is not affected.

**An ignored SNI counts only for its own server.** A client can write any name there. If it connects to an address, the proxy looks the SNI's
name up. If that address is not among the ones it finds, the connection is intercepted. So is one to another name than the SNI's.

**No pattern leaves a tunnel through another proxy closed.** A client can open a session with a proxy, and through that one a tunnel to `bank.example:443`.
Only that proxy knows where the tunnel really goes, and it may be the client's own. So `--ignore-hosts` and `--allow-hosts` do not count there:
the tunnel is intercepted. If your clients go through a company's proxy, put that proxy on `--ignore-hosts`: `^proxy\.corp\.example:3128$`. All
that goes through it then stays closed.

Ignoring a name on a shared CDN ignores all that the CDN serves under that name. With `--allow-hosts`, a connection by another name for a listed
server, or by its address, stays closed.

Apps that pin certificates and connect to an address (`socks5://`) stop working where the proxy finds other addresses than the app
did, or cannot look names up. Let the proxy look the name up instead (`socks5h://`), or add the address as a pattern.

<details markdown>
<summary>Properties files and QUIC</summary>

- In a properties file, commas separate patterns. Commas inside `{...}` belong to the pattern.
- A `CONNECT` whose target an ignore pattern finds is tunnelled before the client's first bytes are read.
- The rules apply to QUIC too: [transparent QUIC](transparent-mode.md#transparent-quic), and QUIC inside CONNECT-UDP
  with [`--masque-intercept-quic`](masque.md#quic-inside-connect-udp-flows). The port is the server's.

</details>

<a id="deciding-what-to-intercept-the-clienthello"></a>

## Decide in code what to open

The proxy reads the client's first TLS message, the ClientHello, before it decides. A filter can look at it:

```java
MicroProxy.bootstrap()
        .withManInTheMiddle(new CertificateAuthorityMitmManager(ca))
        .withFiltersSource(HttpFilters.builder()
                .allowMitmFor(hello -> !"pinned.example.com".equals(hello.sni()))
                .build())
        .start();
```

A `ClientHello` has the server name, the ALPN protocols, the TLS versions and the cipher suites. Later filters find it
in `FlowContext.getClientHello()`. Scripts use [`on_client_hello`](scripting.md) and `ctx.client_hello`.

These are asked in order, and the first "no" leaves the connection closed:

1. `proxyToServerAllowMitm()` in your filters, and the ignore patterns, for the `CONNECT` target.
2. The host patterns, for the target and the SNI.
3. Whether the client offers a protocol the proxy speaks.
4. `MitmManager.shouldIntercept(hello, flow)`.
5. `proxyToServerAllowMitm(hello)` in your filters, which is `allowMitmFor` in the builder.

What the client sends first decides the rest:

| After `CONNECT`, the client sends | The proxy |
|---|---|
| TLS | opens it, or passes it on if told not to; the client then sees the server's own certificate |
| plain HTTP, such as a `ws://` WebSocket | serves it through your filters |
| anything else, or nothing because the server speaks first | passes it on |

<details markdown>
<summary>Limits, exceptions and nested tunnels</summary>

- A ClientHello may take several TLS records, up to 64 KiB, and must arrive within the TLS handshake timeout. A
  malformed or larger one is passed on.
- HTTP/2 without TLS is passed on.
- The [policy](protocol-policies.md) field `serve_plain_http_after_connect` turns the serving of plain HTTP off. It is
  off for HTTP/1 clients with `--littleproxy-compat`.
- With a [TCP interceptor](tcp-hooks.md#raw-tcp-streams), clients that offer only unknown protocols are opened too, as
  raw TCP. `acme-tls/1` never is.
- The same goes for a [`CONNECT` over HTTP/2](http2.md#connect-and-websockets).
- A `CONNECT` inside an open session goes to that session's server. Its tunnel is opened without reading a ClientHello,
  unless the host rules ignore its target ([In front of another
  proxy](chained-proxies.md#in-front-of-an-http-or-https-proxy)).

</details>

<a id="requests-for-another-origin"></a>

**A session reaches one server only.** A request inside whose `Host` or `:authority` names another gets `421`. It never
reaches a filter or a server, and counts in `host.mismatch.mitm` ([why](../security.md#host-and-sni-consistency)).

For a `CONNECT` to an IP address, the name is the one in the SNI. Without SNI, any name passes.

## When a client rejects the certificate

An app that pins its server's certificate ends TLS after its `CONNECT` was answered. `tlsHandshakeFailed` then names the
server it asked for, so your code can leave that server closed from the next connection on:

```java
Set<String> pinned = ConcurrentHashMap.newKeySet();
MicroProxy.bootstrap()
        .withManInTheMiddle(new CertificateAuthorityMitmManager(ca))
        .plusActivityTracker(new ActivityTracker() {
            @Override
            public void tlsHandshakeFailed(FlowContext ctx, boolean clientSide,
                    Throwable cause) {
                if (clientSide && ctx instanceof FullFlowContext tunnel) {
                    pinned.add(tunnel.getServerHostAndPort());
                }
            }
        })
        .withFiltersSource((request, flow) -> HttpFilters.builder()
                .allowMitm(() -> !pinned.contains(request.uri()))
                .build())
        .start();
```

Any client can put a server on such a list. Bound it, or accept only servers you expect.

<details markdown>
<summary>What the context and the access log hold</summary>

- `getServerHostAndPort()` is the host and port of the `CONNECT`, over HTTP/1.1, HTTP/2 and HTTP/3. It is there without
  SNI too.
- For the proxy's own TLS listener, the context names no server.
- The tunnel's record keeps its `200`. It has the failure `TlsFailed`, the flag `DC` and the details
  `downstream_tls_failed`.
- The flag is `SI` if the client stopped until a timeout: the handshake's, or the idle one.
- The details tell it from a failed handshake with the server, which is a `TlsFailed` too.
- If TLS with the server had failed before, that stays the failure.

</details>

<a id="interception-per-client-connection"></a>

## Use another CA or trust per user

`MitmManager.perConnection` picks a manager once for each client connection, after the user has logged in:

```java
Map<String, MitmManager> byTenant = Map.of(
        "alice", new CertificateAuthorityMitmManager(aliceCa, aliceUpstreamContext),
        "bob", new CertificateAuthorityMitmManager(bobCa, bobUpstreamContext));

MicroProxy.bootstrap()
        .withProxyAuthenticator(authenticator)
        .withManInTheMiddle(MitmManager.perConnection(
                flow -> byTenant.get(flow.getClientDetails().getUserName())))
        .start();
```

Return `null` to leave a client's HTTPS closed. Return the same manager for clients that may share server connections.

To decide for each server instead, write a `MitmManager` and override what you need:

| Method | Decides |
|---|---|
| `serverSslContext(host, port, flow)` | what servers are trusted, and the client certificate shown to them |
| `clientSslContextFor(connect, session, flow)` | the certificate shown to the client |
| `configureServerSocket(socket, flow)` | other TLS settings towards the server |
| `shouldIntercept(hello, flow)` | whether to open the connection at all |

`flow` knows the user (`getClientDetails().getUserName()`) and the address (`getClientAddress()`).

<details markdown>
<summary>What this means for pooled connections</summary>

- With `withPoolSharedMitmConnections(true)`, connections are pooled for each manager. Clients with different managers
  never share one.
- A manager that overrides `serverSslContext(host, port, flow)` or `configureServerSocket(socket, flow)` may decide
  differently for each client. Its connections are not pooled.
- Overriding only `clientSslContextFor(..., flow)` changes nothing here.
- `perConnection` uses `MitmManager.forConnection`, which you can also override.
- `serverSslContext` and `configureServerSocket` get a `FullFlowContext` as `flow`, which names the server and the
  route. Each method defaults to the one without `flow`.

</details>

## Keep clients' sessions with servers apart

A server can tell that two connections belong together when the second resumes the TLS session of the first. The
`SSLContext` keeps the sessions, and by default all clients share one. So one client's connection can resume another's
session, and the server learns that both use the same proxy.

To prevent that, give each user, or each group of users, a context of its own:

```java
class SessionsPerUser extends CertificateAuthorityMitmManager {
    private final Map<String, SSLContext> contexts = new ConcurrentHashMap<>();

    SessionsPerUser(CertificateAuthority ca) {
        super(ca);
    }

    @Override
    public SSLContext serverSslContext(String host, int port, FlowContext flow) {
        String user = String.valueOf(flow.getClientDetails().getUserName());
        return contexts.computeIfAbsent(user, u -> SslContexts.systemDefault());
    }
}
```

A user's own connections can still resume. `perConnection` does the same when each manager has a context of its own.

**HTTP/3 to servers is kept apart in the same way.** With `--http3-upstream`, off by default, clients share its connections
and sessions only if they get the same context, or the same object from `serverTrustManager(host, port, flow)` if you
override that.

<details markdown>
<summary>Groups, memory and users without a name</summary>

- Return the same context for a group each time. A new one for every call never resumes, and loads the trust store again.
- The map keeps a context for as long as the proxy runs. Bound it if there can be many groups, such as client addresses.
- Clients without a user name share one context here, under the name `"null"`.
- With such an override, server connections are kept for each client, not shared in the
  [pool](forward-proxy.md#shared-server-connection-pool).
- `systemDefault()` trusts what the JDK trusts. If your servers need another CA, or a [browser
  profile](browser-fingerprints.md), make each user's context with it. With a profile, also override
  `preferredServerHandshake` to return `DEFERRED`.

</details>

<a id="server-tls-failures"></a>

## When TLS with a server fails

A certificate that is expired, revoked or not trusted gives the client `502` on its first request. To answer with your
own page, see [Failure responses](filters.md#failure-responses): the failure is `ProxyFailure.TlsFailed`, and `reason()`
says why.

The access log's `%UPSTREAM_TRANSPORT_FAILURE_REASON%` has the same reason and the message:
`certificate_revoked: Certificate has been revoked, reason: ...`.

| `reason()` | What happened |
|---|---|
| `CERTIFICATE_EXPIRED`, `CERTIFICATE_NOT_YET_VALID` | a certificate is out of its dates |
| `CERTIFICATE_UNTRUSTED` | no trusted CA signed it, or another check failed |
| `HOSTNAME_MISMATCH` | it is for another host |
| `CERTIFICATE_REVOKED`, `REVOCATION_STATUS_UNKNOWN` | revocation checking, if you set it up, refused it or could not tell |
| `ALERT_RECEIVED` | the server refused; `alert()` says how, such as `handshake_failure` |
| `TIMEOUT` | it took longer than `--tls-handshake-timeout` |
| `CLOSED_BEFORE_CLIENT_HELLO`, `CLOSED_DURING_HANDSHAKE` | the server, or a chained proxy, hung up |
| `OTHER` | anything else, such as no common TLS version |

**Servers that reject a server name.** Some answer a name they do serve with an `unrecognized_name` alert.
`--tls-retry-without-sni` tries such a server once more without the name. The certificate is still checked for the same
host.

<details markdown>
<summary>More on reasons and retries</summary>

- `cause()` is the JDK's exception with its whole chain, such as a `CertPathValidatorException` with the reason
  `REVOKED` or a `CertificateExpiredException`. Revocation checking needs a `PKIXRevocationChecker` in your trust
  manager.
- With a [browser profile](browser-fingerprints.md), a missing issuer is `CERTIFICATE_UNTRUSTED`, with a
  `CertPathBuilderException` in the chain.
- `CLOSED_BEFORE_CLIENT_HELLO` means a reset before the proxy could send anything, with
  `org.microproxy.ClientHelloNotSentException` in the chain. It is typical of a chained proxy that drops the tunnel.
- Through a chained proxy, the proxy and the server behind it cannot be told apart.
- A failed handshake is a failed route: the next [chained proxy](chained-proxies.md#retries-and-backoff) is tried, each
  with its own handshake timeout. Only the last failure is answered, with the flag `UF`, and `URX` after several routes.
- A server that answers with something other than TLS gets the client's bytes as a plain tunnel. One that closes or resets
  the connection never does: that is a failed handshake.
- A server that cannot be reached at all fails the `CONNECT` with `502`.

**Retry without a server name**

- Java: `withTlsRetryWithoutSni(true)`. Property: `tls_retry_without_sni`, a [policy](protocol-policies.md) field, so it
  can be set for each client protocol.
- It is off by default, but on for HTTP/1 clients with `withLittleProxyCompatibility()`.
- It applies to servers, not to TLS chained proxies or HTTP/3.
- Nothing is remembered: each new connection pays for the extra handshake. It is logged at `INFO` and counted in the
  cluster's `ssl.retry_without_sni`. The rejected handshake counts in `ssl.connection_error`.

</details>

### Fail the CONNECT instead

By default the proxy answers `CONNECT` first and talks TLS to the server afterwards, so a failure shows on the first
request. To show it on the `CONNECT`, as LittleProxy does, choose `EAGER`:

```java
MicroProxy.bootstrap()
        .onHttp1(p -> p.mitmServerHandshake(MitmServerHandshake.EAGER))
        .start();
```

| `MitmServerHandshake` | TLS with the server happens | If it fails |
|---|---|---|
| `DEFERRED`, the default | after the client's ClientHello, so the server is offered what the client offered | the first request gets `502` |
| `EAGER` | before the `CONNECT` is answered, with the proxy's own offers | the `CONNECT` gets `502` |

<details markdown>
<summary>Which mode applies, and what EAGER changes</summary>

**The first of these decides:**

1. The request's filters: `proxyToServerMitmHandshake()`, or `mitmServerHandshake(...)` in the builder. They can look at
   the logged-in user.
2. A policy you set: `onHttp1(...)`, `onAllProtocols(...)` or the property `policy.mitm_server_handshake`
   (`ProtocolPolicy.mitmServerHandshakeExplicit()`).
3. What the manager prefers: `MitmManager.preferredServerHandshake()`.
4. The preset: `DEFERRED` in `ProtocolPolicy.defaults()`, `EAGER` in `ProtocolPolicy.littleProxy()` and with
   `withLittleProxyCompatibility()`.

**With `EAGER`**

- The server is sent the `CONNECT`'s host as SNI, and offered `http/1.1`, and `h2` if
  HTTP/2 to servers is on. For an IP address there is no SNI.
- If the server picks HTTP/2 and the client then offers only HTTP/1.1, a second connection is made.
- If the ClientHello then says not to open the session, the client is tunnelled over a new connection.
- A server that does not speak TLS and stays silent holds the `CONNECT` until the handshake timeout, then it gets `502`.
- [Transparent](transparent-mode.md) TLS is always deferred.

**With a [browser profile](browser-fingerprints.md)**

- `CertificateAuthorityMitmManager` prefers `DEFERRED` if its upstream context is a profile's
  (`BrowserProfile.sslContext`, known by `FingerprintSslContext.isFingerprint`).
- Your own manager must return `Optional.of(MitmServerHandshake.DEFERRED)` itself.
- An `EAGER` you set is kept, with one `WARNING` in the log: the browser's hello then has the proxy's offers.

**In the logs**

- The mode is in `FlowRecord.serverHandshake()`, `%MP_SERVER_HANDSHAKE%` and the OpenTelemetry attribute
  `microproxy.mitm_server_handshake`.
- A failure shows as `TUNNEL 502` with `EAGER`. With `DEFERRED` it is `TUNNEL 200`, and `502` for the first request.
- With `DEFERRED`, the `CONNECT`'s record (`FlowRecord.Kind.TUNNEL`) is written once the server's handshake is over. It
  carries the failure (`failure()`, `UF`, `proxy_failure:tls_failed`) if every route failed.
- If a later route worked, the record has no failure. The failed attempts are in their `tlsHandshakeFailed` events.
- `proxyToServerConnectionSSLHandshakeStarted`, `proxyToClientResponseSent` and `responseCompleted` come after the `200`
  too.
- A client that cannot finish its own handshake is disconnected.

</details>

<a id="server-name-and-verification-host"></a>

## Connect to an address, check for a name

If you send a request to an IP address or an internal load balancer, say which name its certificate is for:

```java
HttpFilters filters = HttpFilters.builder()
        .resolveWith(hostAndPort -> hostAndPort.startsWith("api.example.com:")
                ? new InetSocketAddress("10.0.0.7", 443) : null)
        .tlsIdentity(hostAndPort -> hostAndPort.startsWith("api.example.com:")
                ? TlsServerIdentity.of("api.example.com") : null)
        .build();
```

| `TlsServerIdentity` | Server name sent | Certificate checked for |
|---|---|---|
| `of(name)` | `name` | `name` |
| `of(name, verificationHost)` | `name` | `verificationHost`, a name or an IP address |
| `of(null, verificationHost)` | the default | `verificationHost` |

By default both are the request's host. For a `CONNECT` to an IP address, the name sent is the one in the client's SNI.
The hook is `HttpFilters.proxyToServerTlsIdentity`, and `null` keeps the default.

**`--mitm-trust-all` checks no names**, these included.

<details markdown>
<summary>When it is asked, and what it changes</summary>

- It is asked before a connection is chosen for each request over TLS, and for a `CONNECT` before the server's
  handshake.
- The address must be [allowed](../security.md#which-servers-clients-can-reach-ssrf).
- If the two names differ, the proxy checks the certificate's alternative names itself, before the connection is used.
  The common name does not count.
- A connection made with an identity serves only requests with the same one. It is not
  [coalesced](http2.md#connection-coalescing), and such requests do not use HTTP/3.
- Scripts have no hook for it.

</details>

<a id="alpn-mirroring"></a>

## HTTP/1.1 or HTTP/2 inside a session

The proxy offers the server only what the client offered, and the client gets what the server picked:

| Client offers | Server picks | Client gets |
|---|---|---|
| `http/1.1` | `http/1.1` | `http/1.1` |
| `h2`, `http/1.1` | `h2` | `h2` |
| `h2`, `http/1.1` | `http/1.1` | `http/1.1` |
| nothing | either | HTTP/1.1 |

With `--no-http2-upstream`, servers are offered only HTTP/1.1, and clients may still use HTTP/2: the proxy translates.
With `--no-http2`, clients never get it.

<details markdown>
<summary>When nothing is mirrored</summary>

- A client without ALPN, such as the JDK's `HttpClient`, can still reach an HTTP/2 server: the server is offered `h2`
  and `http/1.1`.
- A session that reuses a server connection, or runs offline, mirrors nothing. A client that did not offer `h2` never
  gets an existing HTTP/2 connection.
- `http/1.0` is mirrored too. Later connections of the session offer the same protocols.

</details>

## TLS protocol versions

Every TLS connection allows TLS 1.3 and 1.2 only: to clients, to servers and to chained proxies. To change that:

```java
MicroProxy.bootstrap().withTlsProtocols("TLSv1.3").start();   // TLS 1.3 only
MicroProxy.bootstrap().withTlsProtocols().start();            // each SSLContext's own defaults
```

The flag is `--tls-protocols TLSv1.3`, the property `tls_protocols`.

<details markdown>
<summary>Order, old versions and session resumption</summary>

- Each connection enables the versions its `SSLContext` supports. If it supports none, the handshake fails with an error
  that names both lists.
- `SslContextSource.configure`, `MitmManager.configureServerSocket` and `ChainedProxy.configure` run later, so what they
  set wins.
- TLS 1.1 and older stay off in the JDK (`jdk.tls.disabledAlgorithms`), whatever you list.
- A server that refuses these versions is a `TlsFailed`: with a `protocol_version` alert, or `CLOSED_DURING_HANDSHAKE`
  if it hangs up.
- Over TCP, the JDK resumes sessions by itself, [those of other clients
  too](#keep-clients-sessions-with-servers-apart) (`SSLSessionContext`, `javax.net.ssl.sessionCacheSize`,
  `jdk.tls.server.enableSessionTicketExtension`). It sends and accepts no 0-RTT data.
- QUIC has [its own resumption and 0-RTT](http3.md#session-resumption-and-0-rtt).

</details>
