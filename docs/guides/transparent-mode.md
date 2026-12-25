# Transparent mode

In transparent mode clients need no proxy settings: a firewall or gateway redirects their traffic to MicroProxy. The
proxy finds the server by the name the client asks for.

## Set it up

<a id="transparent-tls-and-http"></a>

On a gateway whose clients are behind `eth1`, redirect web traffic to the proxy and start it:

```bash
iptables -t nat -A PREROUTING -i eth1 -p tcp -m multiport --dports 80,443 \
    -j REDIRECT --to-ports 8080

java -jar microproxy.jar --port 8080 --server --transparent --allow-open-proxy \
    --allow-requests-to-origin-server
```

HTTPS now passes through closed, and plain HTTP goes through your filters. To [open HTTPS](mitm.md) too, add `--mitm`
and install the proxy's CA on the clients. You can [leave some sites closed](mitm.md#ignoring-and-allowing-hosts).

**Make sure only the clients it serves can reach it.** As with any forward proxy, the client chooses the server, and such
clients cannot log in. The proxy starts only with `--allow-open-proxy`, which says that your firewall takes care of it.

| Traffic | The server is found by | Needs |
|---|---|---|
| HTTPS and other TLS | the name in the client's TLS hello (SNI), on port 443 | `--transparent` |
| plain HTTP | the `Host` header of each request | `--allow-requests-to-origin-server` too |
| [QUIC](#transparent-quic) | the SNI, on port 443 | `--transparent-quic-port <port>` too |

**QUIC is not redirected by the rule above.** Redirect it [as well](#transparent-quic), or block UDP 443 so that
browsers use TCP.

In Java:

```java
MicroProxy.bootstrap()
        .withPort(8080)
        .withAllowLocalOnly(false)
        .withTransparent(true)
        .withAllowRequestToOriginServer(true)
        .start();
```

### Redirect one machine's own traffic

Run the proxy as a user of its own, here `proxy`, so that its connections are not redirected again:

```bash
iptables -t nat -A OUTPUT -p tcp -m owner ! --uid-owner proxy \
    -m multiport --dports 80,443 -j REDIRECT --to-ports 8080

sudo -u proxy java -jar microproxy.jar --port 8080 --transparent \
    --allow-requests-to-origin-server
```

### What to know

- **The address the client connected to is ignored**, as Java cannot read it. Only the name counts.
- **TLS without a name is refused.** Clients that connect to an IP address send none.
- **Such clients cannot send a password.** With [proxy authentication](authentication.md), their connections are closed
  unless your authenticator accepts clients without one.
- **One session reaches one server.** In an opened session, a request whose `Host` differs from the SNI gets `421`
  ([why](../security.md#host-and-sni-consistency)).

<details markdown>
<summary>What filters see, headers, and settings</summary>

- Filters see a `CONNECT` that the proxy made up from the SNI. It has no answer on the wire. Host rules and hooks work
  as for a real one.
- The proxy adds no `Via` and keeps hop-by-hop headers. A `Connection` header still cannot name a
  [protected header](../security.md#connection-tokens-and-protected-headers). With filters, tracing or
  chained proxies, headers that `Connection` names are removed as a request arrives.
- `--transparent-tls-port` (`transparent_tls_port`) changes port 443.
- The properties are `transparent=true` or `mode=transparent`, and `allow_requests_to_origin_server=true`.
- TLS without SNI gets an `unrecognized_name` alert, and `ActivityTracker.connectionExceptionCaught` hears of it.
- The `421` counts in `host.mismatch.transparent_tls`. The port is not compared.
- A full URL inside a session is a request for that session's server
  ([In front of another proxy](chained-proxies.md#in-front-of-an-http-or-https-proxy)).
- The address the client meant is what Linux calls `SO_ORIGINAL_DST`.

</details>

## Transparent QUIC

Browsers use QUIC (HTTP/3) where they can. Redirect it to a UDP port of its own:

```bash
iptables -t nat -A PREROUTING -i eth1 -p udp --dport 443 -j REDIRECT --to-ports 8443

java -jar microproxy.jar --port 8080 --server --transparent --mitm --allow-open-proxy \
    --allow-requests-to-origin-server \
    --transparent-quic-port 8443 --http3-upstream
```

In Java:

```java
MicroProxy.bootstrap()
        .withPort(8080)
        .withAllowLocalOnly(false)
        .withTransparent(true)
        .withAllowRequestToOriginServer(true)
        .withTransparentQuicPort(8443)
        .withManInTheMiddle(new CertificateAuthorityMitmManager(ca))
        .withHttp3Upstream(true)                      // HTTP/3 to servers too
        .withIgnoreHosts("\\.bank\\.example:443$")    // passed on untouched
        .start();
```

It needs the `quic` and `http3-codec` modules. On the proxy's own machine, exempt its user as above, with `-p udp`.

| The client's QUIC is | When |
|---|---|
| opened as HTTP/3, and seen by your filters | you use `--mitm`, and nothing below applies |
| opened [stream by stream](quic-hooks.md) | the host is in `--quic-hosts`, or it is another protocol and you have a `QuicInterceptor` |
| passed on untouched | there is no MITM manager, a rule or filter says so, or it is another protocol |
| dropped | a filter answers its `CONNECT`, or your authenticator refuses clients without a password |

The rules are those for TLS: [host patterns](mitm.md#ignoring-and-allowing-hosts), `shouldIntercept` and
[`allowMitmFor`](mitm.md#deciding-what-to-intercept-the-clienthello).

**A flow that is passed on can be diverted by a spoofed packet.** The proxy cannot check who sent it. Someone who can
forge the client's IP address, with one of the flow's connection IDs, gets the replies until the client sends again.
They stay encrypted for the client.

<details markdown>
<summary>The exact order of decisions</summary>

The first row that applies decides. `ActivityTracker.transparentQuicFlowDecided` reports each decision and its reason.

| The flow | Becomes |
|---|---|
| A `clientToProxyRequest` answers the made-up `CONNECT`, or the authenticator refuses a client without a password | dropped |
| No MITM manager, or `proxyToServerAllowMitm()` / `allow_mitm` declines | passed on |
| An ignore or allow pattern leaves out the server or the SNI | passed on |
| No `h3` in its ALPN, not a `--quic-hosts` host, and no `QuicInterceptor` (`on_quic_*`) | passed on |
| No SNI (only inside CONNECT-UDP to an IP address), or no `CertificateAuthorityMitmManager` | passed on |
| One of the filters' or the authenticator's answers fails | dropped ([When a hook fails](filters.md#when-a-hook-fails)) |
| `MitmManager.shouldIntercept(hello, flow)` or `proxyToServerAllowMitm(hello)` / `on_client_hello` declines | passed on |
| A `--quic-hosts` host, `h3` included | opened stream by stream |
| ALPN offering `h3` | opened as HTTP/3 |
| Any other ALPN (`doq`, `hq-interop`), with a `QuicInterceptor` | opened stream by stream |

</details>

<details markdown>
<summary>What each kind of flow does</summary>

**Opened as HTTP/3**

- The client gets a certificate from your CA for the SNI, and is served like a
  [reverse proxy's](http3.md#serving-http3-in-reverse-mode) clients.
- Requests go to the SNI's host: over HTTP/3 with `--http3-upstream`, or over TCP if that fails.
- `FlowContext.isTransparentQuic()` and `ctx.transparent_quic` are true.
- `--http3-retry` (`Http3Options.retry`) makes clients prove their address first. Flows that are passed on never have
  to.

**Opened stream by stream**

- The proxy connects to the server first and gives the client the ALPN protocol the server chose.

**Passed on**

- Each flow has a UDP socket of its own, until it is idle for `--transparent-quic-relay-idle-timeout`, 60 seconds by
  default.
- The client talks TLS with the real server.

</details>

<details markdown>
<summary>Clients that change address, versions and limits</summary>

**Clients that move**, such as a phone that goes from Wi-Fi to cellular

- An opened connection follows its client, as with any QUIC server. The new address is checked before much is sent
  there. The proxy's own connection to the server stays.
- A passed-on flow is found by its connection ID, or else by the client's IP address. A new port on the same address
  works.
- A client that changes both address and connection ID is usually lost. With several flows from one address, the wrong
  one may be picked.

**Versions**

- The proxy reads QUIC v1 and v2. A new client with another version is asked to use those. Existing flows are not
  affected.

**Limits** (`Http3Options`); datagrams past one are dropped

| What | In all | For one client IP address |
|---|---|---|
| new clients waiting for a decision | 1024 | 32 |
| flows passed on | 4096 | 256 |

- A new client may take 5 seconds, 16 datagrams and 64 KiB. All together may take 8 MiB.

</details>

<a id="nat"></a>

### Use REDIRECT, not TPROXY

TPROXY does not work: it needs a socket option (`IP_TRANSPARENT`) and replies from the original address, and the JDK can
do neither.

Linux forgets a UDP flow after a time (`nf_conntrack_udp_timeout_stream`, 120 seconds by default). Keep that longer than
the proxy's own idle timeout.

A firewall behind the proxy sees each passed-on flow as a new one, from a new port.
