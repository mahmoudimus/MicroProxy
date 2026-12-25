# Raw TCP and TLS hooks

See, change, drop or add the bytes of protocols that are not HTTP, such as mail or MQTT, also inside TLS that the proxy
opens. For HTTP, use [filters](filters.md). [UDP](masque.md) and [QUIC](quic-hooks.md) have hooks of their own.

## Raw TCP streams

Set one `TcpInterceptor` for the whole proxy. This one changes a mail server's greeting:

```java
MicroProxy.bootstrap()
        .withManInTheMiddle(new CertificateAuthorityMitmManager(ca))      // opens the TLS
        .withDestinationPolicy(DestinationPolicy.builder().connectPort(465).build())
        .withTcpInterceptor((msg, ctx) -> {
            if (msg.fromClient() || !msg.text().startsWith("220 ")) return msg.data();
            return msg.text().replace("ESMTP", "ESMTP (via MicroProxy)").getBytes(UTF_8);
        })
        .start();
```

- **`CONNECT` reaches only port 443 by default.** Open others with `connectPort`, or `--connect-port` on the command
  line ([Security](../security.md#which-servers-clients-can-reach-ssrf)).
- **A read is not a message.** You get whatever one read returned, up to 16 KiB by default. If you look for lines, keep
  the start of one until its end arrives.
- **The interceptor must be thread-safe.** Each direction of a tunnel has a thread of its own.

Scripts use [`on_tcp_message`](scripting.md#tcp-hooks).

### Pick a hook

| Hook | When |
|---|---|
| `tcpStart(ctx)` | both sides are connected |
| `tcpMessage(msg, ctx)` | bytes arrived. Return those to pass on, or `null` or an empty array to drop them. |
| `tcpHalfClose(ctx, fromClient)` | one side finished sending. This is before the end is passed on. |
| `tcpEnd(ctx)`, or `tcpError(ctx, error)` | the tunnel ended, or a read or write failed. Never both. |

`ctx.send(fromClient, bytes)` adds bytes as if that side had sent them. They do not pass through `tcpMessage`.

### Which tunnels

- a `CONNECT` that is not intercepted: no MITM manager, an ignored host, or a protocol that is neither TLS nor HTTP;
- intercepted TLS that [does not carry HTTP](#tls-that-does-not-carry-http), and hosts named with
  [`--tcp-hosts`](#tcp-hosts);
- connections of a `reverse:tcp://` proxy, and [SOCKS](socks.md#socks5-mode) connections that are not HTTP or
  intercepted.

WebSockets go to the [WebSocket hooks](websockets.md#websocket-frames-and-messages) instead.

<details markdown>
<summary>What the context offers, and details of tunnels and closing</summary>

- `TcpContext` has the client connection's `connectionId()` and `clientAddress()`, the target's `host()` and `port()`,
  `sni()`, `alpn()` and `flowContext()`. `tlsIntercepted()` says whether the proxy opened the client's TLS.
- A `TcpMessage` has a `timestamp()`. You may change `msg.data()` in place and return it.
- `ctx.send` works at any time while that direction is open. If `tcpStart` or `tcpMessage`
  throws, [the tunnel is closed](filters.md#when-a-hook-fails).
- Bytes sent from a `tcpMessage` call in the same direction follow the message.
- Within a direction, calls come in order, and the direction waits for each.
- A declined ClientHello, or a server that speaks first, also makes a `CONNECT` a tunnel.
- A `CONNECT` may be an HTTP/1 connection or a stream of an HTTP/2 or [HTTP/3](http3.md#connect-over-http3) one. The
  server may be reached directly, through a chained proxy, or through [a session's own HTTP or HTTPS
  proxy](chained-proxies.md#in-front-of-an-http-or-https-proxy).
- After one side finishes, the other goes on. Intercepted TLS closes the whole connection instead.
- Without an interceptor, tunnels copy bytes through pooled buffers. With one, each message gets an array of its own.

</details>

## TLS that does not carry HTTP

Once the proxy has opened a client's TLS, it decides what is inside: by the protocol the client and server agreed on
(ALPN), or else by the first bytes. What is not HTTP goes through the TCP hooks, decrypted.

**Clients whose ALPN offers no HTTP** are intercepted only if there is an interceptor. Otherwise their TLS is passed on
untouched. When intercepted, the server is offered the client's protocols, and the client gets the server's choice.

`acme-tls/1`, a certificate authority's check of a server, is never intercepted. No certificate of the proxy's could
answer it.

<details markdown>
<summary>How the proxy decides, step by step</summary>

The first row that fits wins:

| The session | Is handled as |
|---|---|
| the client negotiated `h2` | HTTP/2 |
| a [TCP host](#tcp-hosts) | raw TCP |
| ALPN names HTTP/1 | HTTP |
| ALPN names something else (`imap`, `mqtt`, ...) | raw TCP |
| no ALPN, and the server speaks first, as mail servers do | raw TCP |
| no ALPN, and the client's first bytes are a request line | HTTP |
| anything else | raw TCP |

</details>

## TCP hosts

`--tcp-hosts` (`tcp_hosts`, `withTcpHosts(...)`) names hosts whose connections are raw TCP even when they speak HTTP:

```bash
java -jar microproxy.jar --port 8080 --mitm --tcp-hosts '^mail\.example\.com$'
```

- Each is a regular expression, searched for in the target's host name and the client's SNI. Case and ports are ignored. Write the host whole:
  the proxy warns at start about a pattern that finds servers which others can name.
- The SNI counts only for its own server, and no pattern counts in a tunnel through another proxy: the rules are [those of
  `--ignore-hosts`](mitm.md#ignoring-and-allowing-hosts).
- **TLS is still opened**, unlike with `--ignore-hosts`, and the hooks see the decrypted bytes. Filters do not see their
  requests.

## Limitations

A session can be raw TCP only over a server connection of its own. If it uses a shared HTTP/2 connection, a pooled one
or none (offline interception), it is served as HTTP.
