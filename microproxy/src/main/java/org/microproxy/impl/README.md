# `org.microproxy.impl`: exchanges and transports

A client connection runs on one virtual thread in `ClientConnection`. Its code has two layers,
split so that HTTP/2 and HTTP/3 streams ([issue #2](https://github.com/mahmoudimus/MicroProxy/issues/2))
reuse everything but the wire format, on either side:

```
ClientConnection.run / serveRequests     HTTP/1 connection loop   (HTTP/1 only)
        │  request head                  ├─ intercept: ALPN h2 ───────► Http2Connection.serve
        │                                └─ plain listener: preface ──► (frame reader, one thread per stream)
        │                                Http3Listener (UDP) ─────────► ClientConnection.serveHttp3
        │                                                                └► Http3Connection (one thread per stream)
        │                                TransparentQuicListener (UDP) ┐
        │                                MasqueQuic (CONNECT-UDP flows)┴► QuicFlows: decideTransparentQuic, then
        │                                                                 serveTransparentQuic (as serveHttp3),
        │                                                                 serveQuicStreams (QuicSession), or a relay
        ▼
ClientConnection.handleRequest(channel, request)   exchange logic   (any transport)
        │  body, interim responses, response head and body, tunnel, close
        ▼
ClientChannel  ◄── Http1ClientChannel (ByteReader, HttpCodec, Framing, PooledOutputStream)
               ◄── Http2StreamChannel (one per HTTP/2 stream, many at once)
               ◄── Http3StreamChannel (one per HTTP/3 request stream, many at once)

ServerConnection ◄── itself: HTTP/1.1 (ByteReader, HttpCodec.HttpWriter), one exchange at a time
                 ◄── Http2UpstreamStream (one stream of a shared Http2UpstreamConnection, from Http2Origins)
                 ◄── Http3UpstreamStream (one stream of a shared Http3UpstreamConnection, from Http3Origins)
```

## The transport: `ClientChannel`

`ClientChannel` is the client side of one exchange. `Http1ClientChannel` implements it for an
HTTP/1.x connection, which carries its exchanges one after another, so one channel serves them all.
The channel owns:

- **The request body.** `requestBody(request)` checks the request's framing and returns a
  `MessageBody`, which is read piece by piece (`next()`) or as raw bytes (`read()`).
  `HttpCodec.BodyReader` is the HTTP/1 implementation.
- **Connection persistence.** `clientKeepAlive(request)` reads the request's `Connection` header.
  `adaptFraming` re-chunks close-delimited bodies, de-chunks for HTTP/1.0 clients and decides
  whether the connection must close. `setKeepAlive` and `setUpgrade` write the `Connection` and
  `Upgrade` headers.
- **Writing the response.** `writeContinue`, `writeInformational` (dropped for HTTP/1.0 clients),
  `writeHead`, `writeComplete` (a whole response, or a bare head given an empty body),
  `writeContent`, and the fast path `writeData` / `flush` / `writeEnd`.
- **Ending the exchange.** `relay` passes bytes both ways for a `CONNECT` tunnel or after a `101`
  (through a `WebSocketRelay` when filters look at frames or messages: it parses frames, joins
  messages, and inflates and deflates permessage-deflate per hop with `PerMessageDeflate`; or,
  for a raw tunnel with a `TcpInterceptor`, through a `TcpSession` that runs the TCP hooks),
  `reject(status)` answers a malformed request, `close` closes the connection, and
  `closeAfterResponse` closes it after a final response the client may not have read yet: HTTP/1
  shuts its output down and discards what the client still sends (at most 2 s and 1 MiB) before
  closing, since closing with bytes unread or still arriving resets the connection, and the reset
  can discard the response.
- **Writing to a server.** With a body filter the exchange's own thread writes the request body, and
  a socket write has no timeout. `BoundedOutput` gives each write the idle timeout (`limit`): one that
  takes longer has the output of the TCP connection shut down under it, so that the write fails and an
  answer sent before can still be read (`answerBeforeStall`); without one it is a `ServerTimeout`.
- **Waiting.** `awaitUnlessClientLeaves` is the chained-proxy backoff wait, which stops early if
  the client disconnects. For HTTP/1, so does the wait for the server's response, its head
  (`readResponseHead`, from `awaitingServer` to `serverAnswered`) and each read of its body
  (`WatchedBody`): nobody reads the client then, so
  after a second or two a `ClientWatch` does, on a virtual thread of its own. The client's end closes
  the server connection, which ends the wait; the exchange fails as the client's (`ClientFailure`), not
  the server's: no retry, no outlier. What the client sends meanwhile stays in its `ByteReader` for the
  next request. A read cannot be ended without closing the socket, so the response is written while
  the watch still reads, and whoever reads the client next takes the reader back first (`reader()`).
  If the proxy itself ended the HTTP/2 or HTTP/3 stream the client's connection runs in, or that
  stream's connection (`StreamSocket.Stream.endedByProxy`), the wait ends too, but as the proxy's
  close of the client connection does. The stream tells the watch of that itself
  (`StreamSocket.Stream.onEndedByProxy`), as not every client that waits is read: not one with 64 KiB
  kept, nor the TLS 1.2 clients below.
  With `withHalfClosedClients` only a reset is the client's leaving, and TLS 1.2 clients are not watched:
  the JDK ends its own output as it reads their `close_notify`. Not watched either: a `CONNECT`'s wait
  (the server may speak first in its tunnel).
- **Who ended it.** `endedByProxy` says whether the proxy ended the exchange's stream or connection before the
  client did; `clientFailed` records `downstream_local_disconnect` then, else `downstream_remote_disconnect`.
  What the client did counts from when it was received: once a read or a write of its connection has found the end (for
  HTTP/3, once QUIC has), whatever the proxy resets or closes comes after it, though no exchange may know yet
  (`EndedBy`: decided once for each connection and each stream, by whoever is first to find the client's end or to
  begin a close, before a GOAWAY or a refusal tells the client; what ends with its carrier has the carrier's answer). An error that QUIC finds, the client's or its
  own, is the proxy's end, as a protocol error is over HTTP/2 and HTTP/3. An end that is still in the socket, unread, as the proxy closes is not known: the
  proxy ended it then. So it is for an HTTP/3 stream's reset until the stream's reader has it.
- **The exchange's `ClientFlowContext`** (timings, upstream status). For HTTP/1 it is the
  connection's single one; each HTTP/2 or HTTP/3 stream has its own (`FlowContext.getStreamId()`,
  `getHttpVersion()`).
- **How exchanges share the connection:** `logPrefix()` (`[conn N]` or `[conn N stream S]`),
  `multiplexed()` (exchanges run concurrently and need server connections of their own),
  `supportsTunnels()` (`CONNECT` and WebSockets are possible), and `serverConnectionInUse` /
  `serverConnectionDone`, through which a transport closes the server connection of an exchange
  the client cancelled, by a reset or with its connection. An exchange that has none yet waits through
  `ClientWaits`, which the same cancellation ends, unless it makes a connection that others may share. All
  are constants or no-ops for HTTP/1, which allocates nothing more per request.

Write failures surface as `IOException`s, which the exchange logic treats as the client going
away (`ClientFailure`).

## The exchange logic

Everything from `handleRequest` on is the same for any transport, and touches the client only
through `Exchange.channel`:

- proxy authentication, filter creation and every `HttpFilters` hook, including `exchangeEnded`;
- request and response buffering, short-circuit answers, and the failure responder;
- routing, chained proxies with backoff, the server connection pool, stale-connection retries,
  `100-continue` towards the server, and the server side (`ServerConnection`, below);
- response relay, including the choice of the zero-copy body relay when no filter inspects the body;
- the proxy's header rewriting (`Via`, hop-by-hop, `Alt-Svc` h3 stripping), `ResponseSource`,
  timings and trackers.

### The settings of a request: `LiveSettings`

The routes, path rules, login, filters, retry policy, protocol policies and header rules are in one immutable `LiveSettings`.
`handleRequest` takes the one in use (`DefaultHttpProxyServer.live()`) and the `Exchange` keeps it: from there on, what judges
or changes the request reads `ex.live`, or gets it as a parameter. The channels ask the server themselves for the limits and
timeouts they read heads and bodies with, as does what belongs to no request (a connection's lifetime, a refused stream).

### What a thread does its work for: `ScopedState`

Resolvers, the destination checks and the policy log are called from many places, and by users' code in between. What they
have to know of the request at hand is not passed to them but held for the thread, in a `ScopedState`:

- `DecisionLog`: whose request it serves and by which settings, and so its credential's binding;
- `DestinationGuard`: what it may connect to besides what the policy allows: the operator's own destination, the exchange's
  allowance;
- `TimedLookups`: how long its lookups may take, and whose they count as;
- `HeldBytes`: whose share the bodies it buffers count in;
- `BoundedOutput`: how long a write to a server may take;
- `AdminRequests`: the admin request it answers.

Such a value can only be given for the time of a call: `destinations.operator(host, port).run(() -> ...)`. There is nothing
to close, so none is left behind for the next work of a thread. `operator`, `allowance` and the like return a `Within`,
which does nothing until something is run with it; `a.and(() -> b)` is both. An inner call may have another value, also one
that takes something away (`nobodys()`, `allowance(null)`, `serving(null)`), and the outer one is back after it.

- **Another thread has none of it**, not even a structured child task of a filter, which inherits scoped values. Whoever hands
  work over takes along what that work needs: `carry()` of the guard and the log (`HappyEyeballs`), `HeldBytes.serving(held)`
  (the thread that sends a request's body), `onBehalfOf` (`RequestMirror`).
- **Without a value** a thread connects for nobody: the policy alone counts, without exemption. For the others, no value means
  no rule, so a new way to serve a request has to start with `DecisionLog.enter`. These reads rely on it:

  | Read | Without a value | Relied on by |
  |---|---|---|
  | `DecisionLog.bindingOrNone` | no credential's binding | `DestinationGuard` (`judge`, the check of a name, `bindingOrNone`), for what the proxy connects to of itself: health checks, keys, reloads; `ClientConnection`, for the key of an exchange's connections and for whether the cache may answer it |
  | `HeldBytes.currentOrNone`, and `take`, `offer`, `party`, `give`, `apart` | not counted | decoders and readers of bodies outside an exchange (`HttpBodies`, `StoredResponse`, `DiskCacheStore`), and what hands a share on: `RequestPump`, `DecompressedBody`, the read-ahead, `WebSocketRelay`, `RequestMirror` |
  | `BoundedOutput.limitMillisOrNone`, and its `write` | no limit | every write but that of a request with its body: tunnels, heads without a body; `BytePipe`, `Http3UpstreamStream` |
  | `TimedLookups` (`find`) | no limit | lookups that no exchange waits for: at start, health checks, mirrors, a client's DNS |
- **A request to a cluster** moves on to another server when one fails, in the middle of what is run for it. So what it runs with
  asks its `ClusterTarget` which server is the operator's own now, and by which settings it was picked.

From Java 25 on this is a `ScopedValue`, and on older ones a `ThreadLocal` that is always reset. Both are in the one class
that is compiled for Java 21; it says why there is no multi-release jar.

## The server side: `ServerConnection`

The exchange logic writes the request and reads the response through `ServerConnection`'s methods
(`writeRequestHead`, `writeContent`, `writeData`, `writeEnd`, `awaitResponse`, `readResponse`,
`responseBody`, `exchangeDone`, `retryable`), which the class implements for HTTP/1.1 with its
`ByteReader` and `HttpCodec.HttpWriter`. Response bodies are `MessageBody`s, as request bodies
are. `Http2UpstreamStream` overrides them for one stream of an HTTP/2 connection; its
`multiplexed()` is true, and then:

- the exchange ends the stream when it is done (`close()` resets it if it is still open either
  way) instead of keeping, pooling or closing a connection, and never stores it in
  `serverConnections` or `StreamServerConnections`;
- `retryable(e)` is true only for streams the server never processed (`Unprocessed`: `GOAWAY`,
  `REFUSED_STREAM`), so the stale-connection retry resends only those, whatever their method. On an
  HTTP/1.1 connection it resends idempotent requests (`resendable`), and any that was not written
  at all (`NotSent`): `checkStillOpen` looks at an idle connection before a request that is not
  resendable;
- `misdirected()` is true for a stream coalesced onto a connection made for another server name
  that the server answered `421`: the connection stops serving that name, and `readResponseHead`
  sends the request again on a connection of its own (`Misdirected`, through the stale-connection
  retry) when no body has been sent or the body can be sent again; any other `421` is relayed;
- when the client side is an HTTP/2 stream too, the request body is relayed by a `RequestPump`
  on a thread of its own while the exchange's thread relays the response (`fullDuplex`): only
  when no filter or chained proxy sees the body's pieces, so filters are never called from two
  threads at once. HTTP/1 clients stay half-duplex: their next request is read from the same
  buffer after this one's body.

On a plain socket, the two waits every keep-alive request makes, the client connection's for its
next request and `awaitResponseHead`'s for the server's answer, read with no `SO_TIMEOUT`:
`IdleWaits` keeps their deadlines on one daemon thread, which sleeps until the earliest is due and
shuts the input of a socket whose wait passed it, so the read fails with a
`SocketTimeoutException` as a timed read would. A timed read would park its virtual thread with a
timeout, and the JDK arms and cancels a timer for every such park (on JDK 25, by waking the
scheduler's delay thread each time). TLS sockets, reads whose timeout was changed for them, and
reads under the request-head deadline (whose `408` closes lingering, reading on after it), keep
`SO_TIMEOUT`.

`Http2Origins` keeps the HTTP/2 connections by `Key`: the server's authority, and its isolation
(mode, route or hop, MITM manager, and the client connection for private ones). Its index is by
isolation, then by every authority a connection serves: the one it was made for and, with
`Http2Options.coalesceConnections`, those coalesced onto it. `ClientConnection.coalescing` builds
the exchange's `Http2Coalescing.Request` (the TLS context the MITM manager gives the name, and on
direct routes the address, resolved as `connectVia` would and kept for it in `Exchange.preResolve`),
or none, which takes only a connection made for the authority. `Http2Coalescing.Peer` holds what
a connection may serve: its certificate's names, TLS context and address, the origin set of its
ORIGIN frames, and the names it was found to serve or answered `421` for.

## CONNECT: the client's first bytes decide

`handleConnect` decides at the `CONNECT` only what it can without the client: whether
interception is possible at all (a MITM manager, `proxyToServerAllowMitm()`, an ignore rule that
finds the target). When it is, the exchange sets `deferServerTls`, so `connectVia` makes the
connection (TCP, chained proxies, the PROXY header) but leaves its TLS for later: the
`ServerConnection` is `tlsPending`. Pooled TLS connections and a shared HTTP/2 connection
(`Http2Origins.session`, which may be one coalesced for another name) are used as before, and need
no handshake. The `200` is written, and
`serveEstablished` goes on: it relays a tunnel that cannot be intercepted, hands a `CONNECT`
stream to a connection of its own (`interceptStream`, below), and otherwise lets
`interceptOrTunnel` take over (mitmproxy's next-layer decision, `next_layer.py`):

- `peekClient` reads the client's first bytes through the connection's `ByteReader` without
  consuming them (`ensureBuffered`, `peekBuffered`, which grow past one pooled buffer when a
  ClientHello needs it). `TlsClientHello` (ported from mitmproxy's `tls.py` and its
  `tls_client_hello.ksy`) gathers the handshake message from as many records as it spans, up to
  `MAX_MESSAGE_SIZE`, and parses it into the public `ClientHello`. The wait for the first byte
  also watches the server (`serverSpoke`), every `SERVER_FIRST_CHECK_MILLIS`, for protocols where
  the server speaks first; the rest of the ClientHello must come within the TLS handshake
  timeout.
- `ClientStart` says what came: `TLS` (with the ClientHello, which goes into the connection's
  `ClientFlowContext`, where every flow of the connection reads it; inside a `CONNECT` stream, into
  the stream's too), `HTTP`, `OTHER` or `CLOSED`.
- TLS that `declineReason` lets through (host rules, an ALPN offer with no HTTP protocol,
  `MitmManager.shouldIntercept`, `HttpFilters.proxyToServerAllowMitm(ClientHello)`) gets the server
  handshake first (`startServerTls`, offering `upstreamAlpn`: the client's protocols that the proxy
  speaks), then the client's (`intercept`, whose `mirrorAlpn` selector picks the server's choice
  when the server was offered `h2`). The client's buffered bytes start that handshake:
  `Http1ClientChannel.startTls` drains them into `Tls.serverHandshake`, which hands them to
  `SSLSocketFactory.createSocket(socket, consumed, autoClose)`.
- Declined TLS and `OTHER` go to `tunnelAfterPeek`, which relays over the pending connection (or
  a new one when the connection is already TLS, or there is none); the relay reads the buffered
  bytes first. `HTTP` goes to `servePlainSession`: the connection's requests go to the `CONNECT`
  target in `Mode.PLAIN` (`plainSession`), on the pending connection when it is not pooled.
- A failed server handshake does not fail the client: `NotTlsServer` tunnels, and other failures
  intercept without a server connection, so each request reconnects and is answered with the
  failure (a `502`, `TlsFailed`).

Two pieces of the `CONNECT` exchange wait for this: its completion (`connectResponse`, so that
`responseCompleted` and the timings include the server handshake), and the claim on making the
`Http2Origins` connection for its key (`http2Claim`), which is reported once the server handshake
has told whether the server speaks `h2`, so that concurrent `CONNECT`s still share one HTTP/2
connection. Until the ClientHello has come, the claim is marked (`awaitingClientHello`), and
others wait for it at most `CLIENT_HELLO_GRACE_NANOS` (200 ms) from when it was marked: a client
that is slow to send its ClientHello, or never does, cannot hold up other clients' connections. `releaseHttp2Claim` and `completeConnect` run on every path out.

A tunnel that a session's server opened for a forwarded `CONNECT` (`openForwardedTunnel`, below)
goes the same way, with its tunnel as the pending connection.

The same flow serves connections that never sent a `CONNECT`: `serveImplicitConnect` makes one up
(`Exchange.implicit`), for TLS on a transparent listener (`serveTransparentTls`, routed by SNI)
and for `tcp://` reverse proxying. Nothing is written to such a client in HTTP: `respondDirect`
closes the connection instead. Other reverse proxy requests are pointed at the upstream in
`handleRequest` (`reverseProxyTarget`, before the filters) and sent there by
`handleFilteredRequest`, over TLS for `https://` upstreams (`proxyRequest`'s `tls`), unless a
filter gave one an absolute URI of its own (`redirected`), which goes to that URI's server. With
routes, `proxyToCluster` picks the upstream instead ([Reverse proxy
routes](#reverse-proxy-routes-routetable-and-clusterbalancer)).

SOCKS clients take the same way (`serveSocks`, on a SOCKS listener or when `startsLikeSocks` sees
their first byte). `SocksHandshake` (ported from mitmproxy's `Socks5Proxy`, in `modes.py`) runs the
handshake up to the request through the connection's `ByteReader`, within the TLS handshake
deadline (`ensureBuffered`), asking the authenticator through `socksAuthenticator` (credentials as
Basic on a `CONNECT` to `0.0.0.0:0`; `recordAuthentication` is shared with `authenticate`). The
request becomes an implicit `CONNECT` that knows its SOCKS version (`Exchange.socks`), and SOCKS
replies stand in for the HTTP answers: `answerConnect` writes the success reply where it would
write the `200`, after connecting, and `respondDirect` hands every refusal to `refuseSocks`, which
picks the reply code from the `ProxyFailure` that `respondFailure` noted (`Exchange.socksFailure`)
or from the refusal's status. Without a MITM manager, `handleConnect` still sends a SOCKS
connection through `interceptOrTunnel` (`inspect`), marking its plain connection `tlsPending` so
that `peekClient` watches the server and `tunnelAfterPeek` and `servePlainSession` reuse it;
`declineReason` declines every ClientHello then, and plain HTTP is served as HTTP. Its tunnels
reach `relay` only through `serveEstablished`, `tunnelAfterPeek` and `relayDecrypted`, as a
`CONNECT`'s (forwarded or not) and a `tcp://` reverse proxy's do, so each gets the `TcpSession`
(`tcpSession`) that runs the TCP hooks.

## HTTP/2: `Http2Connection` and `Http2StreamChannel`

When an intercepted handshake or the proxy TLS listener negotiates ALPN `h2` (offered with
`withHttp2`, on by default when the optional `http2-codec` module is present: `Http2Support`, which
also says whether a server left at the default falls back to HTTP/1.1), `intercept` hands the TLS socket to
`Http2Connection.serve`, on the connection's own thread; `run` does the same on the TLS listener.
With `withHttp2Cleartext`, `run` does the
same for a plain connection whose first bytes are the connection preface (and with
`withHttp2CleartextOnly`, answers any other connection with `SETTINGS` and `GOAWAY`
`PROTOCOL_ERROR`, written out as bytes so that the class does not need the codec)
(`ByteReader.startsWith`, which consumes nothing; the bytes already read are handed over); that
connection has no `CONNECT` target, so its requests are made absolute-form from `:scheme` and
`:authority` and are never answered `421`, and its streams authenticate one by one
(`authenticateStream`, which leaves the connection's authentication state alone).

Writing frames, send flow control, SETTINGS and PING are `Http2Endpoint`'s, which
`Http2UpstreamConnection` shares.

- **Threads.** The connection's thread reads frames (`FrameReader`, `HpackDecoder` are its alone)
  and demultiplexes them. Each stream's request starts a virtual thread that runs
  `ClientConnection.handleStream` (the exchange logic) through the stream's
  `Http2StreamChannel`. A shared timer thread checks every connection for idleness, a missing
  SETTINGS acknowledgement and stalled writes; it never blocks, and starts a thread for anything
  that writes.
- **Locks.** `writeLock` serializes writing: the `FrameWriter`, the `HpackEncoder` (a header block
  is encoded and written under one hold, so blocks reach the client in encoding order) and the
  socket. It is held for one DATA frame at a time, and is fair on an agent's tunnel, at both its ends:
  otherwise a large body, whose thread takes it again at once, would keep the other streams waiting while
  the peer reads slowly. Elsewhere it is not fair, which costs less with many small answers at a time.
  `stateLock` guards the stream map, the `FlowController` windows and each stream's
  buffered request data. A thread that needs both takes `writeLock` first, then `stateLock`, never
  the other way round, and nothing is written or flushed under `stateLock`. Stream threads wait on its
  conditions: their own for request data (and resets), the connection's `windowOpened` for send
  window. There is no `synchronized`.
- **The reading thread never waits to write.** Two ends that each wait to write before they read again
  wait for ever once both directions are full. So a reading thread takes no lock that a writer may
  hold, and writes nothing, not even with the lock free, since the socket may be full: what it has to
  write (PING and SETTINGS acknowledgements, WINDOW_UPDATE, RST_STREAM, GOAWAY) it leaves in
  `HandedFrames`. Whoever holds `writeLock` writes those in their order as it takes the lock and before
  it lets it go (at the outermost hold only: an RST_STREAM must not come between a stream's id and its
  HEADERS); with nobody writing, a virtual thread does. A SETTINGS acknowledgement changes the
  encoder's table and the frame size as it is written. HEADERS are never the reading thread's: a
  request's answer, a 431 too, comes from its stream's thread. At most 1000 frames wait (Envoy's
  default for the control frames it queues); a peer that would leave more unread is closed with
  `ENHANCE_YOUR_CALM` (`outbound_control_flood`), and a server closed so has reset its exchanges, for
  retries and outlier detection. What a frame's writing completes (a reset stream's place given back, a
  wait for GOAWAY) runs once, whether it was written or dropped, with no lock held, and once another
  thread can be started for what comes next: it may wait for a frame of its own. In the tests a write
  by the reading thread, or with `stateLock` held, fails (`checkMayWrite`). `TunnelHttp2`, an agent's
  end of an HTTP/2 tunnel, reads by the same rule. A known limit: a TLS 1.3 peer's KeyUpdate that asks
  for one back has the JDK write it on the thread that reads.
- **What the reading thread waits for.** `stateLock`, which nobody holds while writing or waiting for
  window (the conditions let it go); towards a server, `Http2Origins.lock` too, under which nothing is
  written or closed; towards a client, `goAwayLock`, under which a GOAWAY is shown to the interceptor and
  queued, not written. `settingsLock` is held during a write, and the reading thread never takes it.
  A reset stream's server connection is closed by a thread of its own (`ServerConnection.closeAside`).
- **A connection inside a tunnel.** The rule is each connection's own. The thread that reads the inner
  connection reads from a stream of the outer one, and gives that stream's window back as it reads:
  that WINDOW_UPDATE it writes itself, and may wait for the outer connection's writer. This does not
  close a circle: an outer write waits only for the network, that is for the other end's outer reader,
  and that one waits for no writer and no inner reader, since what an inner reader has not taken yet is
  bounded by the stream's window. (`TunnelSaturationTest`, with both directions full and an inner
  reader that waits so.)
- **Window taken before the writer.** DATA takes its window and then waits for `writeLock`; the peer's
  SETTINGS may make the window smaller, and be acknowledged, in between. A stream's window that is
  negative as its DATA gets the lock says so: the bytes go back and are taken anew (`takeBack`).
- **The end of a connection.** GOAWAY, resets at a drain timeout, answers that began before the client
  ended its side, and TLS's close_notify have a bounded time (`LAST_WRITE_MILLIS`, 250 ms), after which
  the transport is cut. (Not so an exchange that closes its own stream: its RST_STREAM waits for a
  writer that is held up until the idle timeout.) A connection to a server is marked (`ending`) before
  its GOAWAY is queued, and takes no stream after. `goAwayLock` keeps a client's GOAWAY before the
  frames of whoever finds it sent. As the proxy stops, what may wait for a peer runs for its clients
  together, and for its HTTP/2 connections to servers (`ServerConnection.forEachTogether`, which gives up
  after four times that and has the rest cut); what calls trackers and chained proxies runs on the
  thread that stops it, which may hold a lock they need. One client's own server connections close one
  after another.
- **Flow control.** DATA from the client is debited from the windows and buffered per stream
  (an `ArrayDeque` of the frames' arrays), at most the stream's window; the stream's body reads
  (`MessageBody`) credit the windows back with WINDOW_UPDATE once half a window has been read.
  Data that will never be read (a stream that ended or was reset) is credited back to the
  connection. Response DATA waits until the stream and the connection both have window, in frames
  of at most 16 KiB (or the client's SETTINGS_MAX_FRAME_SIZE if smaller). While more of the response
  is at hand, a frame may stay in the output buffer; one that leaves nothing of either window is
  flushed as it is written, since the client may open them only for what it got.
- **Ending streams.** END_STREAM in both directions closes a stream; a stream whose response is
  complete while the client still sends gets `RST_STREAM NO_ERROR`, one abandoned by the exchange
  `CANCEL` or `INTERNAL_ERROR`. A client's RST_STREAM marks the stream reset (its waits and writes
  fail) and closes its server connection, so the exchange stops waiting on the server. Late
  frames for recently reset streams are ignored.
- **Hardening** (`org.microproxy.Http2Options`): the concurrent stream limit, rate limits for
  rapid resets and cheap frames, the SETTINGS ack timeout, stream id parity and ordering, the
  header list limit, and the codec's own limits (frame size, header block size, CONTINUATION
  count, HPACK). See [HTTP/2, Limits](../../../../../../../docs/guides/http2.md#limits) for the table.

`Http2StreamChannel` defines what the HTTP/1-only `ClientChannel` operations mean for a stream:
`clientKeepAlive` is always true; `adaptFraming` only drops `Transfer-Encoding`; `setKeepAlive`
does nothing; `setUpgrade` adds the upgrade fields to a WebSocket's 101, which filters see as
for HTTP/1, and `writeHead` sends it as the extended CONNECT's `:status 200`; `writeContinue`
sends `:status 100` only to a client that sent `expect: 100-continue`, and `writeInformational` forwards other 1xx as interim HEADERS; `writeData`
copies into DATA frames; `close` resets only the stream; `reject` answers and ends it.
`relay` runs the shared `Tunnel` (and `WebSocketRelay`) on the stream's `MessageBody` input and flow-controlled
DATA output. Successful CONNECT HEADERS leave the stream open even for a FullHttpResponse with
an empty payload. END_STREAM half-closes a direction; RST closes only the stream's server
connection (or server stream), not its carrier. A request for another authority in an
intercepted session gets `421` before reaching the exchange, and so does an extended CONNECT;
a plain CONNECT's authority is a tunnel's target, and a `:scheme http` request's a proxy request's,
which the exchange forwards (below).

RFC 8441 `:protocol websocket` is represented internally as a GET upgrade request, with a generated
HTTP/1 key, so existing exchange and frame filters work unchanged. `tunnelProtocol` and
`secureWebSocket` retain the stream's tunnel intent independently of rewritten request headers.
`:protocol connect-udp` becomes the same kind of GET upgrade (origin-form, its path naming the
UDP target) and, on a connection to the proxy's own listener, the stream is the `UdpFlow.Client`
of a CONNECT-UDP flow ([below](#connect-udp-udpflow)). Unknown extended protocols get 501 without
dialing a TCP tunnel.

A CONNECT stream is intercepted when an HTTP/1 CONNECT would be (`interceptStream`): the stream
is shown as a socket (`tunnelSocket`, a `StreamSocket`: its streams are the tunnel's DATA,
`setSoTimeout` is the read timeout, `shutdownOutput` sends END_STREAM, `close` ends the output and
fails reads), the JDK's `SSLSocket` is layered over it, and a `ClientConnection` of its own serves
it with `serveTunnel`, on the stream's thread. Its server TLS is deferred as for HTTP/1, so
`serveTunnel` runs `interceptOrTunnel` (above) on the stream's bytes, with the stream's exchange:
the ClientHello decides, a declined or non-TLS stream is relayed through the nested connection's
`ByteReader` (which holds the bytes read), and plain HTTP is served by its loop. Then `intercept`:
HTTP/1, or HTTP/2 inside HTTP/2. (So is a forwarded tunnel's stream, below, with its hop.) It
takes the outer connection's client details, PROXY header and MITM manager; its HTTP/2 connections
to servers are keyed and owned by the outermost connection (`owner`). `mitmManager()` chooses under
`mitmLock`, since CONNECT streams may ask at once. A reset of an open tunnel is not a rapid reset.
`StreamSocket` needs only `StreamSocket.Stream` of its stream (read timeout, end of output,
close), which `Http2UpstreamStream` provides too, for TLS through a proxy's tunnel (below).

### Proxy requests inside a session: the session's server as the client's proxy

A client that uses an HTTPS proxy, whose session MicroProxy intercepts, or an HTTP proxy, whose
session MicroProxy serves as plain HTTP (`servePlainSession`, `plainSession`), asks that proxy for
tunnels and plain-HTTP URIs inside the session. Both kinds of session set `mitmHostAndPort`, and
inside one a `CONNECT` or an absolute-form request is a proxy request for that server
(`isProxyRequest`).

`handleConnect` hands a `CONNECT` with `mitmHostAndPort` set to `forwardConnect`, which treats the
session's server as a chained proxy for the tunnel:

- **The hop.** A `Hop` names the proxy (`host:port`), whether it speaks TLS (`tls`: false for a
  plain session's), how it is reached (`parent`: another hop, for sessions nested in forwarded
  tunnels, or null for the usual routes), the `CONNECT` as it was forwarded (whose fields,
  `Proxy-Authorization` included, open every tunnel through it), and the proxy as an
  `InterceptedProxy`, the `ChainedProxy` that server connections through it carry.
- **The connection to the proxy** (`proxyConnection`): an idle HTTP/1.1 connection of the session
  (the first attempt only, and only one that reaches the proxy itself, `nextHopIsOrigin`), a
  stream on an HTTP/2 connection under the key the session's requests use (`Http2Origins.stream`),
  or a new connection made by `connect` with the session's routes (the chained proxy manager is
  asked about `CONNECT proxy:port`): TLS with the MITM manager for an HTTPS proxy, and for an HTTP
  proxy `Mode.TUNNEL`, a plain socket or a tunnel through chained proxies, never a connection
  that hands an HTTP chained proxy its requests (`ServerConnection.reachesOrigin`).
  `Http2UpstreamStream` sends a CONNECT's HEADERS without END_STREAM, with `:authority` its target;
  `Http2UpstreamConnection` frames no body after its 2xx (`StreamState.tunnel`).
- **The exchange.** `forwardConnect` runs `exchange` as for any request (filters, trackers,
  stale-connection retries; a CONNECT never has a streamed body), and `relayResponse` relays a
  refusal as any response, keeping `Proxy-Authenticate`. A 2xx stops there (`Exchange.tunnelOpened`),
  and `openForwardedTunnel` takes over. The tunnel becomes a connection to the target
  (`throughTunnel`: over the HTTP/1.1 connection's socket and reader, or the upstream stream's
  `StreamSocket`; `through` is the tunnel, which closes with it, and `tunnelThroughProxy` keeps
  half-closes), `tlsPending` when MITM applies to the target (and no ignore rule finds it). The
  response filters see the 2xx, and `serveEstablished` goes on with the hop as for a `CONNECT` to
  this proxy: `relay`, or, for an HTTP/2 client, `interceptStream` with the hop (`via`) given to
  the nested connection, while an HTTP/1 connection gives up the proxy's session
  (`releaseSessionConnections`), takes the hop itself, and serves the tunnel. Either way
  `interceptOrTunnel` reads the tunnel's ClientHello: `serverSpoke` watches the server through the
  tunnel (the stream's buffered DATA, over HTTP/2), `startServerTls` runs the proxy's TLS to the
  target inside it (`layerServerTls`), mirroring the client's ALPN and SNI, `tunnelAfterPeek`
  relays it, and `servePlainSession` serves plain HTTP over it.
- **Inside the tunnel** (`via` set), every other server connection is a new tunnel through the
  hop (`connect` → `connectThrough`: `proxyConnection`, CONNECT, `throughTunnel`, then
  `layerServerTls` for TLS, offering what a direct connection would). `lookupRoute` offers only
  that way, `usesPool` is false (the connections carry one client's credentials), and HTTP/2
  connections (the tunnel's own too, when its handshake chose `h2`: `adoptForSession`) are keyed
  by the hop's id and owned by the hop (`http2Owner`), which the connection serving the session
  (`Hop.consumer`) closes when it closes.
- **Half-closes.** Over an HTTP/2 stream, END_STREAM; over an HTTP/1.1 TLS connection, a TLS 1.3
  `close_notify` (`ServerConnection.tunnelThroughProxy`), which leaves the other direction open,
  where other TLS tunnels close the whole socket; over plain TCP, a TCP half-close.

An absolute-form request goes through `handleFilteredRequest`, which tells the client's absolute
URIs from the filters' by `redirected`: an absolute URI other than the one the request arrived
with (`Exchange.originalUri`) is a filter's, and goes straight to its server (the pin lifted);
the client's, unchanged, makes the exchange a proxy request (`Exchange.proxyForm`), pinned to
`mitmHostAndPort`. `proxyRequest` then keeps it in absolute-form (`nextHopOrigin` false), puts
back the client's `Proxy-Authorization` that the hop-by-hop stripping removed, routes it as a
`CONNECT` to the proxy would be (`routeFor`), never leases it from the pool (with a pool, or
plain with a chained proxy manager, its connections are keyed apart: `|proxy`), and connects a
plain one with `Mode.TUNNEL`. `relayResponse` keeps the proxy's `Proxy-Authenticate`. Upstream
HTTP/2 sends it as `:scheme http` (`Http2UpstreamStream.requestFields`), and an HTTP/2 client's
`:scheme http` request in an intercepted session is turned into absolute-form rather than
answered `421` (`Http2Connection`).

`ClientFlowContext.forwardedVia` (set by `handleRequest`, cleared for a filter's redirect) is what
`FlowContext.forwardedVia()` returns for the exchange: the session's server for a forwarded
CONNECT or proxy request, the hop's proxy inside a tunnel.

### Who picks the server

The rule that keeps the paths apart: a client's own `CONNECT` or absolute URI picks the server
only where the client is entitled to, and a filter's absolute URI always may.

- **Forward proxy** (no session): the request's authority is the server, by design, and its
  scheme says how to reach it: an `https://` (or `wss://`) URI, which an HTTP/2 stream's `:scheme
  https` becomes, or a secure WebSocket's extended `CONNECT`, goes over TLS that the proxy opens
  (`proxyRequest`'s `tls`, `Mode.TLS`), exactly as an intercepted session's requests do: the same
  `connectVia` and `serverTls` (the MITM manager's server context, `TlsFailed` and `UF` on
  failure), pool and `Http2Origins` keys, `Http2Coalescing.Request`, HTTP/3, and, through an HTTP
  chained proxy, a `CONNECT` tunnel (`isNextHopOrigin` is true for TLS) rather than absolute-form.
  With `withTlsOrigination(false)`, `handleFilteredRequest` refuses such a request the client sent
  (`originatesTls`: not a filter's `redirected` URI) with `BadRequest` before routing it.
- **Inside a session** (intercepted TLS, or plain HTTP after a `CONNECT`): the session's server,
  which the `CONNECT` chose; the client's proxy requests go there as they are (above).
- **Transparent**: the SNI (or `Host`) chooses, by design; inside an SNI-routed session, as in any
  session.
- **Reverse proxy**: never the client. `reverseProxyTarget` makes an absolute URI origin-form for
  the upstream before any filter runs (its authority survives only as a kept `Host`), so
  `redirected` cannot mistake it for a filter's; HTTP/2's `:authority` is only `Host`; and
  `handleFilteredRequest` refuses `CONNECT` (`400`) unless the proxy made it up (`implicit`, for
  `tcp://`, whose target is the upstream), the proxy is a relay (its users' `CONNECT`s go down a
  tunnel, `connectThroughTunnel`, never to the host they name), or the connection is an agent's
  tunnel (`agentTcp`: the relay's `CONNECT <backend>:<port>` becomes the agent's own host, and
  `TunnelTcp.allows` answers `403` to any other host or unlisted port). Only filters and scripts
  send requests elsewhere. With routes, the client's host, path and headers pick among the
  configured clusters, and nothing else.

### The concurrency audit

Everything the exchange logic touches on `ClientConnection`, and what makes it safe with streams
running at once:

| State | Before | Now |
|---|---|---|
| Authentication (`authenticated`, `accepted`, `acceptedUser`, `clientDetails` user) | per connection, one exchange at a time | only touched outside intercepted sessions (HTTP/1, sequential); streams exist only inside one and inherit its authentication (`multiplexed()` skips it) |
| `mitmHostAndPort`, `connectionMitm` / `mitmChosen` | written at the `CONNECT` | unchanged: written before any stream thread starts, only read by streams |
| `via` (a session inside a forwarded tunnel) | none | written before the session's requests start (in the nested connection's constructor, or by an HTTP/1 connection's own thread), only read by streams |
| `serverConnections` (one per target) | one exchange at a time per connection | still HTTP/1's; streams take server connections from `StreamServerConnections` (thread-safe, idle ones per target, never shared by two streams), given back once the response has been read and before the client can see its end (`releaseBeforeEnd`, so the client's next stream finds it idle), and a reused one gets the stream's `FullFlowContext`; streams on HTTP/2 connections to servers come from `Http2Origins` (thread-safe, shared by design) and are never kept |
| `ClientFlowContext` timings and upstream status | the connection's | per stream (`new ClientFlowContext(connection, streamId)`) |
| `logPrefix` in exchange log lines | the connection's | the exchange's (`Exchange.log`) |
| `HttpLogger` sequence numbers | keyed by `FlowContext` | keyed by `getConnectionContext()`, an `AtomicLong` per connection |
| `ActivityLogger` maps, user maps keyed by `FlowContext` | one entry per connection | `equals` includes the stream id: one entry per exchange |
| `ConcurrencyLimiter` permits, `exchangeEnded`, `HttpFilters` | per exchange | unchanged: per exchange, already thread-safe across connections |
| `idle`, graceful stop | the HTTP/1 loop's flag | `isIdle()` asks the HTTP/2 or HTTP/3 connection (no open streams); `stopGracefully()` sends GOAWAY |
| `close()` | closes everything | also fails every stream (`Http2Connection.closed`, `Http3Connection.closed`) and closes busy stream server connections |

## HTTP/2 to servers: `Http2UpstreamConnection` and `Http2Origins`

With `withHttp2Upstream` (on by default with the codec), `connectVia` offers ALPN `h2` on TLS connections to servers (for
intercepted HTTPS, and for the `https://` URIs and secure WebSocket extended CONNECTs of forward-proxy
clients). A connection whose handshake picks `h2` is marked
(`ServerConnection.http2`) and handed to `Http2Origins.adopt`, which runs it as an
`Http2UpstreamConnection` (the "carrier" keeps its socket, pool slot and trackers) and keeps it for
other exchanges. `proxyRequest` first asks `Http2Origins.stream` for a stream; `handleConnect` asks
`Http2Origins.session` whether the session's requests will have a connection, and then makes none.

- **Keys.** `http2Key`: mode, target, route (`routeKey`), MITM manager (`mitmPoolKey`), the address
  the filters chose on a direct route (`chosenKey`), and the
  client connection (`"|conn" + id`) unless `http2Owner` says the connection may serve every
  client: the shared pool's own rule (`usesPool`: no PROXY header, no MITM manager that sets up
  server TLS per client). Private connections close with their client (`closeOwnedBy`).
- **Making connections.** A connection with room (`reserve`: below the server's
  SETTINGS_MAX_CONCURRENT_STREAMS, which `start` reads before the first stream) is used first.
  Otherwise the exchange claims the making of the next one for its key (`connecting`), and others
  wait for it, once, instead of making their own; the claimant reports how it went (`adopt`,
  `negotiatedHttp1`, `connectFailed`). Keys whose server chose HTTP/1.1 are remembered
  (`http1Only`) so their exchanges stop waiting for each other.
- **Threads.** A virtual thread per connection reads frames (`readFrames`); exchange threads write
  their own requests and wait for their stream's response heads and data. The shared timer closes
  connections idle for the idle timeout, and ones whose writes stall.
- **Locks.** `writeLock` and `stateLock` as in `Http2Endpoint`. A stream gets its id under `writeLock`
  as its HEADERS are written (`open`), taking `stateLock` briefly to register it, so ids reach the
  server in order.
  `Http2Origins.lock` may be held while taking a connection's `stateLock` (to reserve a stream),
  never the other way round. No `synchronized`. The reading thread never waits to write, as above.
- **Flow control.** A stream's response data is buffered up to its window and credited back
  (`consumed`) only as the exchange reads it; the connection's window is credited back as data
  arrives, so a stalled stream holds up no other.
- **Late frames.** HEADERS and DATA for a stream that closed are ignored, however long ago it did: a
  server may answer a cancelled request until it reads the RST_STREAM. Those of a stream that was
  never opened are a connection error.
- **Failures.** `GOAWAY` stops new streams and fails those above its last stream id with
  `Unprocessed`; `REFUSED_STREAM` too. Other resets and connection errors fail their streams with
  plain `IOException`s, which the exchange logic turns into `ServerFailure`s (502, or a reset
  client stream once the response has started). Late frames on streams the proxy reset are
  ignored.
- **Bytes.** The connection reads and writes the carrier's raw socket streams (throttled like it)
  and counts bytes per frame, for the stream's `FullFlowContext`.

### WebSockets to origin servers

`Http2UpstreamStream` sends a WebSocket GET upgrade as extended CONNECT only after the origin
advertises SETTINGS_ENABLE_CONNECT_PROTOCOL. A successful 2xx response is represented internally
as 101, with the HTTP/1 accept value where needed; `responseStatus` preserves the actual status for
exchange timings. Its tunnel I/O uses DATA and END_STREAM, and `close` resets only that origin
stream. Without the setting, `proxyRequest` releases the reserved stream and opens a separate
HTTP/1 connection while keeping the shared HTTP/2 connection for ordinary requests.

## Frame interception: `Http2Frames`

With a `FrameInterceptor` (`withFrameInterceptor`), each `Http2Endpoint` gets an `Http2Frames`
(`frames`); without one, `frames` is null and every path below is the old one, behind a null
check, so frames cost nothing extra. `Http2Frames` converts between the codec's frames and the
public `org.microproxy.frames.Http2Frame`, runs the interceptor, and checks what it returns
against the rules `FrameInterceptor` documents (`check`), putting END_STREAM where it belongs
(`withEndStream`); a result that breaks a rule, or a throwing interceptor, is no
verdict, and `unjudged` says what becomes of the frame: the stream of DATA and HEADERS is reset
(`Http2Endpoint.unjudged`), a client's connection ends for its SETTINGS, and a connection to a
server, which clients share, never does. The exception's cause is a `HookFailedException`, so that
`ClientConnection` neither retries nor counts it against the server (`HookFailures.causedBy`).

- **Received frames.** Both connections' `onFrame` count the frame against the rate limits first
  (`countReceived`, on the client side), then `intercepted` shows it to the interceptor and acts on
  what comes back as if the peer had sent it. HEADERS are decoded before interception and the
  result's fields handed to `onHeaders(id, endStream, ..., fields, ...)`, so HPACK state never
  depends on the interceptor; a block over the header list limit skips interception. DATA goes to
  `onData(id, wireLength, data, endStream)`: the first DATA acted on carries the frame's wire
  length (or an empty one does, if none is), and the difference between what the window counted
  and what the stream gets is credited back at once (padding, data removed) or owed from later
  credit (data added, a negative `unacked`). Bytes nobody will read are credited back as soon as
  they are worth a WINDOW_UPDATE, without waiting for reads that may never come. The reader
  delivers extension frames (`setDeliverUnknownFrames`) only when there is an interceptor.
- **Sent frames.** `writeHeaders`, `writeData`, `writeReset`, `writeGoAway`, `writePreface`,
  `sendWindowUpdates`, `applySettings` and `answerPing` show their frame to the interceptor before
  taking `writeLock` (or leaving it to be written), and write what comes back (`writeFrames`, which encodes HEADERS under
  `writeLock` as before). `writeData` cuts data into pieces of at most `MAX_DATA_FRAME` first, and
  each DATA result then waits for window at its own size (`writeDataFrames`), so flow control
  counts what is actually sent. `Http2UpstreamConnection.open` is the exception: the HEADERS that
  open a stream are intercepted under `writeLock`, after the stream got its id, so ids reach the
  server in order.
- **Context.** `flowOf(stream)` and `flowOf(id)` give the exchange's `FlowContext` (the stream
  channel's, or the upstream stream's `FullFlowContext`); `frameConnectionId`,
  `frameClientAddress` and `frameServer` describe the connection for frames that belong to no
  exchange. A private upstream connection reports its owner's client connection; a shared one, -1.
- **SETTINGS received** are checked by `stricterSettings`, which applies both the original and the
  edited frame to the current peer settings and refuses an edit that would make the proxy less
  strict than the original; the edited values are then applied, as received ones would be.

Live HTTP/3 has `Http3Frames` (below). `org.microproxy.frames.Http3FramePipeline` (with
`Http3Streams`, which alone touches `http3-codec`, loaded once the pipeline is built) applies the
same rules to HTTP/3 stream bytes relayed by other means.

## HTTP/3: `Http3Connection` and `Http3StreamChannel`

With `withHttp3` (when the optional `quic` and `http3-codec` modules are both present:
`Http3Support`), `DefaultHttpProxyServer.start` binds an `Http3Listener`, a `QuicServer` on the
UDP port with the TCP listener's number, offering ALPN `h3` with the certificate the TLS
listener's `SslContextSource.getKeyMaterial` gives (or, for a reverse proxy, a
`CertificateAuthorityMitmManager` issues for the SNI). Each established QUIC connection becomes a
`ClientConnection` of its own (a constructor without a socket: its `Http1ClientChannel` is never
attached), served by `serveHttp3` on the server's connection executor, so a graceful stop waits
for it as for TCP clients.

`Http3Connection.Role` says who the client takes the proxy for:

- `REVERSE`: a reverse proxy's listener; requests are origin-form, for the upstream.
- `FORWARD`: a forward proxy's listener, next to its TLS listener (a forward proxy without one,
  and a transparent proxy, refuse to start with HTTP/3). Requests are made absolute-form from
  `:scheme` and `:authority` (`Http3Messages.toHttp1(head, bodyFollows, true)`), as an HTTP/1
  client sends a proxy, and each stream authenticates on its own (`authenticateStream`, a `407`
  on the stream), as `h2c` streams do. Only this listener sends SETTINGS_H3_DATAGRAM and accepts
  QUIC DATAGRAM frames (`Http3Listener.serverConfig(..., datagrams)`: the `max_datagram_frame_size`
  transport parameter), for CONNECT-UDP; the others refuse them, since nothing would read them.
  It advertises no `Alt-Svc`: its responses are its servers'.
- `INTERCEPTED`: a transparent QUIC flow (below), whose `target` is the SNI's host. A request
  for another host gets `421` before any exchange (`misdirected`, by host only: the port is the
  one a firewall redirected), as on an intercepted HTTP/2 connection; a plain `CONNECT` and a
  `:scheme http` request are proxy requests for that server, which the client takes for its
  proxy, and go there (`forwardConnect`, proxy requests), as over HTTP/2.

`Http3Endpoint` is what both ends of an HTTP/3 connection share, as `Http2Endpoint` is for HTTP/2:

- **Streams.** `start` opens the proxy's control stream (SETTINGS: QPACK_MAX_TABLE_CAPACITY,
  MAX_FIELD_SECTION_SIZE and QPACK_BLOCKED_STREAMS, then `extensionSettings`: a client's
  connection adds ENABLE_CONNECT_PROTOCOL, and a forward proxy's H3_DATAGRAM) and its QPACK
  encoder and decoder streams. `awaitPeerSettings` waits, briefly, for the peer's SETTINGS where
  they decide something (an upstream's extended CONNECT, a client's HTTP Datagrams). `acceptStreams`
  takes the peer's streams on the connection's thread: each unidirectional one is read on a
  virtual thread of its own (control: SETTINGS, GOAWAY; QPACK encoder and decoder instructions;
  unknown and reserved types abandoned with `STOP_SENDING H3_STREAM_CREATION_ERROR`, within a
  rate limit; push streams are an error, since the proxy never sends MAX_PUSH_ID), and request
  streams go to `onRequestStream`.
- **QPACK.** One `QpackEncoder` and one `QpackDecoder` per connection, both with the dynamic table
  (`Http3Options.qpackMaxTableCapacity`, 4096 by default). `encodeFields` encodes a section and
  writes the instructions it needs under one hold of `encoderLock`, so they reach the peer in
  order. `decodeFields` decodes under `decoderLock`; a section that waits for the encoder stream
  waits on its condition, at most the idle timeout (H3_REQUEST_REJECTED then), and one blocked
  stream past QPACK_BLOCKED_STREAMS is a connection error. Section acknowledgements, stream
  cancellations and insert count increments go out on the decoder stream as they arise.
- **Locks.** `encoderLock`, `decoderLock`, `stateLock` (the peer's settings and GOAWAY, the rate
  limits) and `controlLock` (writing the control stream) are independent: none is taken while
  another is held, except that applying the peer's SETTINGS takes `encoderLock` and then, after
  releasing it, `stateLock`. No `synchronized`.
- **Errors.** An `Http3Exception` that is a connection error closes the QUIC connection with its
  code (`connectionError`); a stream error resets the stream both ways with its code.

Each request stream has an `Http3StreamReader`, which reads its frames on a virtual thread of its
own (decoding field sections, running the interceptor, checking frame order and
`content-length`) and queues the head, the body and the trailers for the exchange, at most 64 KiB
of body ahead: past that its reading waits, and QUIC, which credits the peer only for what is
read, holds the peer back. An `Http3MessageWriter` writes the stream's HEADERS, DATA and trailers
and ends it with the FIN; its writes wait for QUIC's flow control and send window.

`Http3Connection` serves a client:

- **Threads.** The connection's thread accepts streams. Each request stream starts its reader and
  a virtual thread that waits for the request head, turns it into an HTTP/1-style request
  (`Http3Messages.toHttp1`: origin-form or, by the role, absolute-form, `Host` from `:authority`,
  version `HTTP/3.0`, chunked towards HTTP/1.1 servers when the length is unknown) and runs
  `ClientConnection.handleStream` through the stream's `Http3StreamChannel`. HTTP/3 has no
  END_STREAM flag on HEADERS, so the thread waits up to 20 ms for the stream's end before deciding
  that a request without `content-length` has a body (not for a `CONNECT`, whose stream stays open).
- **CONNECT** (`Http3Messages.toHttp1Connect`). A plain `CONNECT` is an HTTP/1.1 client's, its
  target `:authority`. An extended `CONNECT` becomes the HTTP/1.1 upgrade an HTTP/1.1 client
  sends for its `:protocol`: a `GET` with `Connection: Upgrade` and `Upgrade` (`websocket`, with a
  generated `Sec-WebSocket-Key`, absolute-form on a forward proxy; `connect-udp`, origin-form,
  since its authority is the proxy's own). The stream remembers `:protocol` and `:scheme`
  (`requestRead`). The reader marks a `CONNECT`'s stream: HEADERS after the request's are a
  connection error H3_FRAME_UNEXPECTED (RFC 9114 section 4.4), and an extended one's DATA are no
  message body (`hasBody` is false).
- **Answered before any exchange.** A head over MAX_FIELD_SECTION_SIZE gets `431` (the decoder
  still processed the section, so the connection goes on), a malformed one a stream error
  H3_MESSAGE_ERROR (a WebSocket's `:scheme` must be `http` or `https`, its `:path` absolute), and
  an intercepted connection's request for another host `421`.
- **Limits** (`org.microproxy.Http3Options`): the request streams a client may have open are
  QUIC's limit (`maxConcurrentBidiStreams`), which the transport enforces; MAX_FIELD_SECTION_SIZE
  defaults to the HTTP/1 parser limits; rate limits for unknown and empty frames, unknown streams
  and requests reset before their response (Rapid Reset) end the connection with
  H3_EXCESSIVE_LOAD.
- **Ending streams.** A stream whose response is complete while the request still arrives gets
  `STOP_SENDING H3_NO_ERROR`; one the exchange abandons is reset both ways with
  H3_REQUEST_CANCELLED, one that failed with H3_INTERNAL_ERROR. A client's reset closes the
  exchange's server connection, as an HTTP/2 RST_STREAM does; a reset that ends an open tunnel
  (`tunnelOpen`) is no rapid reset.
- **Graceful stop.** GOAWAY names the first stream not processed; later streams are refused with
  H3_REQUEST_REJECTED, and the connection closes once its streams are done and the client has
  closed it, or after two seconds.
- **Resumption and early data.** `Http3Listener.serverConfig` gives every QUIC server that
  serves HTTP/3 (the HTTP/3 listener, the transparent QUIC listener and `MasqueQuic`'s) session
  tickets sealed with the proxy's `Ticketer` (one per `DefaultHttpProxyServer`, `quicTicketer`,
  typed `Object` so the class loads without the module; its clock leaps two lifetimes when
  `CertificateFiles` takes changed certificates in use, which drops the keys of before) and, with `Http3Options.zeroRtt`, 0-RTT
  under one anti-replay `EarlyDataPolicy` they share (`quicEarlyDataPolicy`), so that a ticket's
  early data is accepted once in all. `QuicFlows.streamsConfig`, for QUIC intercepted stream by
  stream, has no ticketer: no resumption, no 0-RTT. A QUIC server hands out a connection that
  accepted 0-RTT before its handshake completes, so `serveHttp3` may start on one still
  handshaking. `readRequest` checks the stream's `receivedEarlyData()`: such a request marks its
  `ClientFlowContext` (`earlyData`, which `FlowContext.isEarlyData()` and `ctx.early_data`
  report), gets `425` if it is a `CONNECT` (extended or not) or not `replaySafe` (`GET`, `HEAD`
  or `OPTIONS` without a body), and otherwise gets `Early-Data: 1` before any filter runs.
  Requests are not held for the handshake.

`Http3StreamChannel` is `Http2StreamChannel` over QUIC: `clientKeepAlive` true, `adaptFraming`
drops `Transfer-Encoding`, `setKeepAlive` does nothing, `writeContinue` answers only `Expect:
100-continue`, `close` resets the stream. Its `ClientFlowContext` has the QUIC stream id and
`HttpVersion.HTTP_3_0`. Tunnels work as HTTP/2's:

- **Opening.** `writeHead` turns the response that opens a tunnel (a `CONNECT`'s 2xx, or the `101`
  of an extended `CONNECT`, which `setUpgrade` gave `Upgrade` and `Connection` for filters) into
  HEADERS `:status 200` without the FIN, minus `Sec-WebSocket-Accept`, `content-length` and
  `transfer-encoding`, and sets `tunnelOpen` before writing it.
- **Relaying.** `relay` runs the shared `Tunnel` between the reader's body (as an input stream,
  with a read timeout of its own: `Http3StreamReader.setReadTimeout`) and a `TunnelOutput` of
  DATA frames, with the WebSocket relay or the TCP hooks; the stream's FIN half-closes one
  direction (`endTunnelOutput` is the writer's `end`). When the tunnel ends with either side
  unfinished, `closeTunnelStream` resets what is left: H3_CONNECT_ERROR for a `CONNECT` (RFC 9114
  section 4.4), H3_REQUEST_CANCELLED for a WebSocket (RFC 9220).
- **As a socket.** `tunnelSocket` gives a `StreamSocket` over the same streams, so
  `interceptStream` serves an intercepted `CONNECT`'s TLS with a `ClientConnection` of its own
  inside the stream, and `interceptOrTunnel` reads its first bytes: the ClientHello peek, the host
  rules, ALPN mirroring, plain HTTP, `--tcp-hosts`, the TCP hooks and forwarded hops, as for
  HTTP/1 and HTTP/2. `closeTunnel` fails reads (`closeInput`) and ends the output, or resets it
  when a write is in progress.

### CONNECT-UDP: `UdpFlow`

On a forward proxy that serves CONNECT-UDP (`DefaultHttpProxyServer.connectUdpTemplate` set: with
HTTP/3, or `withConnectUdp`), an extended `CONNECT` with `:protocol connect-udp` on its HTTP/3
listener or an HTTP/2 connection to its own listener reaches `handleFilteredRequest` as `GET
<path>` with `Upgrade: connect-udp`, after authentication and `clientToProxyRequest`, and goes to
`handleConnectUdp`; so does an HTTP/1.1 request that is that upgrade itself (`connectUdpUpgrade`).
Anywhere else the extended `CONNECT` gets `501`, through the `ClientChannel.udpClient()` being null
or the template. The flow's client (`UdpFlow.Client`) is the transport's: `Http3StreamChannel`,
`Http2StreamChannel`, or `Http1ClientChannel.UdpClient` over the connection.

- **The target.** `ConnectUdpTemplate` matches the request's path (and query) against the URI
  template (`Http3Options.connectUdpTemplate`, by default
  `/.well-known/masque/udp/{target_host}/{target_port}/`), percent-decoding the variables; no match
  is a `400`. The route is looked up as for `CONNECT host:port` (`lookupRoute(connectRequest(..))`):
  chained proxies carry no UDP, so a route without the direct fallback is refused (`502`).
  `proxyToServerRequest` may answer; the bounds (`connectUdpMaxFlows`, in total in
  `DefaultHttpProxyServer.udpFlows`, a `UdpFlowBound`, and per connection in
  `Http3Connection.addUdpFlow` and `Http2Connection.addUdpFlow`; an HTTP/1.1 connection has one)
  give `503`; `resolveServer`
  resolves the name with the filters' resolution hooks and the server's `HostResolver`; a
  `DatagramChannel` is connected to the address.
- **Accepting.** The flow is attached to the connection (its datagrams are routed from then on),
  then the proxy's `101` with `Upgrade: connect-udp` and `Capsule-Protocol: ?1` goes through
  `serverToProxyResponse` and `proxyToClientResponse` (a filter may refuse with another answer),
  and `writeHead` sends it as `200` on an HTTP/2 or HTTP/3 stream, as it is to an HTTP/1.1
  client. `UdpFlow.run` then relays on the exchange's thread.
- **HTTP Datagrams.** `Http3Connection.receiveDatagrams`, a virtual thread started with the first
  flow, reads the connection's QUIC DATAGRAM frames: a quarter stream ID (one over 2^60 - 1, or
  none, is H3_DATAGRAM_ERROR) and content for that stream's flow; other streams' are dropped.
  `sendHttpDatagram` sends one when the client's SETTINGS (waited for) have H3_DATAGRAM and it fits
  `maxDatagramSize`; otherwise `Http3StreamChannel.sendDatagram` writes a DATAGRAM capsule on the
  stream. Content is a context ID, then for ID 0 a UDP payload; other IDs are dropped.
- **Capsules.** The stream's DATA (for HTTP/1.1, the connection's bytes after the `101`) are
  capsules (RFC 9297 section 3.2), which `UdpFlow` reads with the stream's read timeout set to a
  fraction of the idle timeout (`IdleChecking`): DATAGRAM capsules go the way QUIC datagrams do,
  unknown ones are skipped without being buffered, one too large for a UDP payload ends the flow.
  HTTP/2 and HTTP/1.1 have no datagrams: every payload goes to the client as a capsule
  (`UdpFlow.datagramCapsule`), in `Http2StreamChannel.sendDatagram`'s DATA, which wait for send
  window under the stream's `tunnelOutput` lock, or on the connection under the client's own.
- **Queues and threads.** Each direction has a bounded `Queue` (`connectUdpQueue`: datagrams and
  bytes) that drops what does not fit, and a virtual thread that sends from it (to the target's
  socket; to the client, as QUIC datagrams or capsules, which wait for flow control); a third
  thread receives from the target. The `UdpInterceptor` runs on the sending threads, not the
  connection's datagram thread. ICMP errors (`PortUnreachableException`) are ignored, as UDP
  does.
- **Ending.** The client's FIN ends the flow and is answered with the proxy's FIN (or a reset, when
  a capsule write is blocked: over HTTP/2 and HTTP/1.1 after waiting briefly for the capsule
  being written, which the client may have read before it ended its side); so does the idle
  timeout (`connectUdpIdleTimeout`). A socket failure resets the stream with H3_CONNECT_ERROR
  (HTTP/2: `CANCEL`; HTTP/1.1: the connection closes). `end`, once, marks the flow's place
  ending (`UdpFlowBound.Place.ending`), closes the queues and the socket, detaches the flow from
  the connection and gives its place in `udpFlows` back, then ends the stream and calls `udpEnd`.
- **Places.** A request's place in `udpFlows` (`UdpFlowBound.Place`) goes back once, whichever
  comes first: before a refusal is written, in `end`, or on the connection's reader as soon as it
  sees the client end the flow (`UdpFlow.endSeen`), the connection's count with it, before it
  reads on. `Http2Connection` does it in `onRstStream`, for END_STREAM in `onData` and
  `onTrailers`, in `resetStream`, and for all its flows in `closed` and on a connection error
  (`udpFlowsEnded`), under `stateLock` (the bound's lock is taken last). `Http3Connection` does it
  on a stream's reset (`clientReset`) and end (the reader's `onEnd`), and in `closed`; since its
  streams are read each on a thread of its own, a request that finds a bound full first asks QUIC
  which flows' streams the client already ended, reset or stopped (`releaseEndedFlows`,
  `QuicStream.peerDone`), so a request on the same connection finds room in the order QUIC
  received the frames. Over HTTP/1.1 the flow's thread is the connection's reader. A request that
  still finds the total full waits on `UdpFlowBound`'s condition, at most
  `connectUdpReleaseWait`, while some flow holding a place is ending: across connections nothing
  orders a client's end of one flow before its next request.

## Transparent QUIC: `TransparentQuicListener` and `QuicFlows`

With `withTransparentQuicPort`, `DefaultHttpProxyServer.start` binds a `TransparentQuicListener`:
a `QuicServer` (offering `h3`, with `Http3Listener.serverConfig`, whose certificate selector asks
the `CertificateAuthorityMitmManager` for the SNI's certificate) whose `QuicServer.DatagramFilter`
is a `QuicFlows`'. The QUIC server's receiving thread routes the datagrams of its own connections
first, by the connection IDs it issued; everything else goes to `QuicFlows.filter`, which keeps
flows by client address.

`QuicFlows` holds the per-flow logic, apart from any socket, so that the transparent listener and
QUIC inside CONNECT-UDP flows (`MasqueQuic`, below) share it. Each flow has an `Origin`, which
says what the flow's server is (`destination`: the SNI's host on the transparent TLS port for the
listener, the CONNECT-UDP target for a flow), where it is (`address`), which `ClientConnection`
decides on it (`connection`), and whether it relays a flow itself (`relay`: a CONNECT-UDP flow
sends the held datagrams to its target and keeps the rest; the listener's flows get a socket of
their own, here). `QuicFlows` takes the QUIC server it serves in `start`, after the server exists,
since the server's filter is its own.

- **Pending.** A client's first Initial (a v1 or v2 long header Initial, in a datagram of 1200
  bytes or more) starts a `Flow` keyed by the client address and the Initial's Destination
  Connection ID, within the pending bounds. Its datagrams are held, and `QuicClientHello` (ported
  from mitmproxy's `quic/_client_hello_parser.py`) reads them: it decrypts each Initial packet on
  a copy with the keys of `Keys.initial(version, dcid, true)`, decodes the frames
  (`FrameDecoder`), puts the CRYPTO data where its offset says (a `TreeMap` of received ranges),
  and once the first `4 + length` bytes are there, hands the message to `TlsClientHello.parse`.
  Anything unreadable drops the flow. A datagram of another version, or not QUIC, with no flow
  goes back to the QUIC server, which answers Version Negotiation or drops it.
- **Deciding**, on a virtual thread per flow: the origin's `ClientConnection` (a new
  `ClientConnection(server, clientAddress)` for the listener) runs `decideTransparentQuic`, which
  marks its `ClientFlowContext` (`transparentQuic`), records the ClientHello, reports the client
  and a made-up `CONNECT` to the origin's destination to trackers, asks the authenticator (unless
  the connection is authenticated already), makes the filters (kept as `quicFilters` until the
  flow ends, for `exchangeEnded`) and applies the same checks as `declineReason` (the host rules
  against the destination and the SNI on its port), then the ALPN: `h3` is `INTERCEPT`; a
  `quicHosts` host, or another ALPN with a `QuicInterceptor`, is `STREAMS`; another ALPN without
  one is `RELAY`; then whether a certificate can be issued, `shouldIntercept` and
  `proxyToServerAllowMitm(hello)`. It answers `INTERCEPT`, `STREAMS`, `RELAY` or `DROP`, with
  why.
- **Stream by stream** (`STREAMS`): still on the deciding thread, `ClientConnection.connectQuic`
  connects to the server (`QuicSession.connect`: a `QuicClient` of the flow's own, the client's
  SNI and ALPN protocols, the manager's `serverTrustManager`), waiting up to the pending timeout.
  The client is then accepted with a `ServerConfig` of its own (`streamsConfig`: an ALPN selector
  answering the server's choice, DATAGRAM frames when the server takes them, room for streams of
  both kinds), which `QuicServer.inject(from, datagram, config)` gives the connection the held
  Initials start. The accepted connection and the server's go to
  `DefaultHttpProxyServer.acceptQuicStreams`, which serves them with `serveQuicStreams`.
- **Intercepting.** The held datagrams are injected into the QUIC server in order, under the
  listener's lock, and the flow stays (state `INTERCEPTED`) for the pending timeout to inject
  stragglers until the endpoint routes them itself. The deciding `ClientConnection` waits in
  `accepting`, keyed by the client address and that Destination Connection ID, which the accepted
  `QuicConnection` names (`initialDestinationId`); `DefaultHttpProxyServer.acceptTransparentQuic`
  then serves it on the connection executor with `serveTransparentQuic`, which is `serveHttp3`
  with `mitmHostAndPort` set: the requests go to the SNI's host as an intercepted session's do,
  and `sessionHello` is null, so servers are offered `h2` and `http/1.1` (the client's ALPN says
  only `h3`). With Retry, the QUIC server answers the injected Initial; the client's next Initial
  (a new Destination Connection ID) starts a pending flow again, whose ClientHello is matched to
  the `accepting` entry of its address and SNI instead of being decided on again.
- **Relaying.** The SNI's host is resolved with the server's `HostResolver`, and a connected
  `DatagramChannel` of the flow's own sends the held datagrams, then each one the filter matches
  to the flow. A virtual thread reads the server's datagrams, learns the server's connection IDs
  (the Source Connection ID of its long header packets) and sends them to the client with
  `QuicServer.send`, from the listener's socket. The filter matches a client's datagram to a
  flow by the Initials' Destination Connection ID or a learned server ID; failing that, anything
  but an Initial goes to the address's most recently active relayed flow.
- **Clients that move.** An intercepted connection follows its client inside the QUIC module (the
  endpoint routes by connection ID, the connection validates the new path and answers there), so
  `QuicFlows` has nothing to do for it. A relayed flow's client that moves sends short header
  packets from an address with no flow: `QuicFlows.moved` looks for the flow in `byServerId` (every
  relayed flow's known server IDs, tried at each length in use, `serverIdLengths`), then among
  `relayedByIp` of the client's IP address by the longest common prefix of at least
  `MIN_CID_PREFIX` (4) bytes with a known server ID (`byPrefix`), then the most recently active
  flow of that IP address. `rekey` moves the flow to the new address in `flows` and
  `relayedByIp` (and the per-IP count when the IP changed), and `Flow.client`, which is volatile,
  is where `relayReplies` sends from then on. `learnClientId` adds the Destination Connection ID
  of a client packet that matched no known ID, at the length all the flow's server IDs share (none
  when they differ), so that later packets match exactly; `remember` keeps at most 8 IDs per flow,
  forgetting the oldest. Long header packets never move a flow (migration comes after the
  handshake), so a new client's 0-RTT packets cannot be taken for another flow's.
- **Ending.** A sweeper thread, every half second or so, forgets pending flows past their
  timeout, intercepted flows past their routing window, `accepting` entries whose handshake never
  completed, and relayed flows idle past `transparentRelayIdleTimeout`, telling their
  `ClientConnection`s (`endTransparentQuic`: filters' `exchangeEnded`, `clientDisconnected`).
- **Locks.** One `ReentrantLock` guards the flows, the indexes, the counts and `accepting`; it is held while
  injecting and while writing to a relay's socket, so datagrams keep their order, and never while
  deciding, resolving, connecting or calling trackers. The QUIC server's endpoint lock is taken
  under it (by `inject`), never the other way round; so are a CONNECT-UDP flow's queue locks (an
  origin relaying a flow). No `synchronized`.

### QUIC relayed stream by stream: `QuicSession`

`QuicSession` pairs the client's connection, accepted by the proxy, with the proxy's connection
to the server, and implements `QuicContext` for the `QuicInterceptor` (when there is none, for a
`quicHosts` host, it relays without hooks).

- **Threads.** Two virtual threads accept the streams each side opens and open each on the other
  connection (`openBidirectionalStream` waits while the peer's stream limit is reached, which
  holds further streams back, and keeps the order, so stream IDs usually match); two relay
  datagrams, dropping one the receiver does not take or that is too large; and each stream has,
  per direction, a pump and a watcher.
- **Pumps.** A pump reads at most 16 KiB (`BUFFER`) from the source, calls `streamData` and
  writes the result to the sink, blocking while the sink's flow control holds it: nothing is
  buffered beyond the one read (and, with framing, a message's bytes), so flow control is end to
  end. The source's FIN calls
  `streamFinished`, then closes the sink's output; a `QuicStreamException` of kind `RESET` calls
  `streamReset` and resets the sink with the same code; one of kind `STOPPED` (the sink's side
  asked to stop) is a stop. Each direction's `Direction` has a lock its writes, and
  `QuicStreamContext.send` from other threads, take; `send` from the hook's own thread queues the
  bytes until the hook's result is written, as `TcpSession` does.
- **Messages.** The session's framer is chosen once, in the constructor: only when the
  interceptor's class overrides `streamMessage` (checked by reflection, cached in a `ClassValue`,
  as `ClientConnection` checks filters' WebSocket hooks), by `QuicFraming.framerFor(alpn, host,
  sni)`. Then each `Direction` has a `MessageAssembler`, and the pump hands it each read instead
  of calling `streamData`: it keeps the bytes that do not make a whole message (asking the
  `MessageFramer` for the length of the next one, which a length prefix gives before the rest has
  arrived), and returns the whole ones. Each goes through `streamMessage`; what it returns is
  framed again (`MessageFramer.frame`) and written under the direction's lock, or, for a message
  whose `fromClient` names the other direction, sent there as `QuicStreamContext.send` sends.
  A hook that throws, a payload that cannot be framed, or bytes kept when the source finishes
  reset the stream (`Stream.end`), unless `HookFailures` lets them pass. When the
  assembler fails (a message over `maxMessageSize`, or a framer that throws or says a length below
  1), `Stream.abort` marks both directions ended under their locks first, so that neither pump
  passes on what a peer does in answer (a server that finishes its side when its input is reset),
  then resets both sinks and stops both sources with the framing's error code; the hooks are not
  told. Without a framer nothing is kept, and the pump is as before.
- **Watchers.** A sink's STOP_SENDING shows only when a write fails, so a watcher waits for it
  with `QuicStream.awaitStopped()` and then, once per direction, calls `streamStopped`, asks the
  source to stop with the same code (which ends the pump's read) and resets the sink.
- **Ending.** Either accept loop ending (its connection gone) ends the session: the other
  connection is closed with the same application code and reason (an application close) or with
  code 0, both are closed, the threads joined, and `quicEnd` or `quicError` called.
  `ClientConnection.close` closes a session that is running, for the proxy's stop.

### QUIC inside CONNECT-UDP flows: `MasqueQuic`

With `Http3Options.connectUdpInterceptQuic`, a forward proxy serving CONNECT-UDP (over any
transport, with or without its HTTP/3 listener) makes one `MasqueQuic`:
a `QuicFlows` over `QuicServer.unbound`, a QUIC server without a socket. `serveUdpFlow` attaches
each flow to a port of `connectUdpQuicPorts` (`MasqueQuic.attach`), giving it an address of its
own (an IPv6 unique local address with a counter) and an `Inner`, the flow's `Origin`:

- **The first datagram** the client sends decides (`Inner.fromClient`, called by
  `UdpFlow.fromClient` before it queues a payload): a QUIC Initial of a version the proxy reads
  puts the flow in `QUIC` mode, and so does a packet of a connection the unbound server knows
  (`QuicServer.knows`, by connection ID): an intercepted connection its client carried over from
  another flow, which follows it here as to a new address. Anything else puts it in `RELAYED`
  mode, for good.
- **QUIC mode.** Payloads go to the unbound server's `receive` under the flow's address: those of
  an intercepted connection reach it by connection ID, others go through the server's filter to
  `QuicFlows.filter`, which holds and decides as for the listener. The server's datagrams for the
  address go back into the flow (`UdpFlow.toClientFromProxy`), past the UDP hooks.
- **Relaying.** `Inner.relay`, under the flows' lock, switches the flow to `RELAYED` and queues
  the held datagrams for the target (`UdpFlow.toTargetFromProxy`, through the UDP hooks); a
  datagram that raced the switch reaches `QuicFlows.filter` and is handed back
  (`Origin.takeRelayed`), after them.
- **Deciding** uses a `ClientConnection(parent, targetAddress)`: the MASQUE client's address,
  user, PROXY header and MITM manager, authenticated already, and `pinnedServer`, the flow's
  address, which `resolveServer` returns for the session's server. An intercepted HTTP/3
  connection's `mitmHostAndPort` is the target, or, for an IP address, the SNI on the target's
  port, so the server's certificate is checked against the name.
- **Ending.** `UdpFlow.end` calls `Inner.ended`: the flow's address is forgotten, its pending flows
  and handshakes too (`QuicFlows.forget(origin)`), the intercepted connections still on the
  flow's address are closed (`Origin.intercepted` hands each to `MasqueQuic`; one that moved to
  another flow stays), and a relaying client connection is told.

## HTTP/3 to servers: `Http3UpstreamConnection` and `Http3Origins`

With `withHttp3Upstream`, `proxyRequest` asks `Http3Origins.stream` for a stream before any TCP
connection, when the server is known to speak HTTP/3 (`http3Port`) and the request goes there
directly (`directRoute`: no chained proxy, no hop, no PROXY header, not a proxy request); even a
TCP connection at hand (the one an intercepted `CONNECT` made) waits for later. Requests from any
client, HTTP/1, HTTP/2 or HTTP/3, take this way. A WebSocket does when the server's SETTINGS
(waited for up to the handshake timeout) enable extended CONNECT: `Http3UpstreamStream` sends it
as `CONNECT` with `:protocol websocket` and shows its 2xx as an HTTP/1.1 server's `101`, and its
DATA are the tunnel's (`tunnelInput`, `tunnelOutput`); otherwise the WebSocket takes an HTTP/1.1
connection of its own, as without HTTP/2's RFC 8441.

- **Learning.** `relayResponse` hands every response from a TLS server to `Http3Origins.learn`
  before filters or the h3 stripping see it: an `h3` alternative on the server's own host
  (`AltSvc.http3`; other hosts are never used) is remembered for its `ma`, and `clear` or `ma=0`
  forgets it. `withHttp3UpstreamHosts` patterns name servers reached over HTTP/3 without an
  advertisement, on their URI's port. An intercepted transparent QUIC flow tells it that its host
  speaks HTTP/3 on its own port (`spoke`), once the client's handshake is complete, unless an advertisement says
  otherwise. A failed connection forgets that (`failed`), but no advertisement.
- **Keys and sharing.** One `Http3UpstreamConnection` per server, port and trust (the MITM
  manager's `serverTrustManager`, or the JDK's default trust store; a manager whose context the
  proxy cannot reproduce keeps the server on TCP), shared by every client: nothing about a QUIC
  connection is particular to one. A `QuicClient` endpoint per trust and address family makes them.
- **Making a connection** (happy eyeballs, lite). The exchange that needs one claims its making;
  others for the same key wait for it, once, up to the handshake timeout. A handshake that fails
  or outlasts `upstreamHandshakeTimeout` (1 s) sends them all over TCP, and the key stays on TCP
  for `upstreamFailureTimeout` (5 minutes).
- **Streams.** `Http3UpstreamConnection.open` opens a request stream, waiting while the server's
  stream limit is reached; `Http3UpstreamStream` writes the request through an
  `Http3MessageWriter` and reads the response through an `Http3StreamReader`, on the exchange's
  thread, as `Http2UpstreamStream` does. Its `close` resets what is still open of the stream.
- **Failures.** A GOAWAY stops new streams and fails those it did not process with `Unprocessed`,
  as does a reset with H3_REQUEST_REJECTED: the exchange logic sends those again. The QUIC idle
  timeout is a `SocketTimeoutException` (`504`); other resets and connection errors are
  `IOException`s (`502`, or a reset client stream once the response has started).
- **Resumption and 0-RTT.** The `QuicClient`s of an `Http3Origins` that check servers with one trust
  manager share a `SessionCache` (`Trust.sessions`), so a new connection to a server resumes with
  the last ticket it sent (and skips its Retry with a NEW_TOKEN token). Each trust manager has its
  own: a resumed session's certificate is not checked again. `proxyRequest` passes `replaySafe` (`Http3Connection.replaySafe`:
  `GET`, `HEAD`, `OPTIONS` without a body); with `upstreamZeroRtt`, a connection made for such a
  request comes from `connectEarly` and may still be handshaking, sending 0-RTT data.
  `Http3UpstreamConnection.open` lets only replay-safe requests take a stream before the
  handshake completes; others wait for it (`Unprocessed` past the handshake timeout).
  `Http3UpstreamStream` notes whether it sent its request early on its own initiative (no
  `Early-Data` field): a `425` to such a request is `Unprocessed`, sent again after the
  handshake; a `425` to a request that arrived early from its client goes back to the client.

### HTTP/3 frames: `Http3Frames`

With a `FrameInterceptor`, each `Http3Endpoint` gets an `Http3Frames` (`frames`), as each
`Http2Endpoint` gets an `Http2Frames`; without one, `frames` is null and nothing is converted.
`Http3StreamReader` shows each received frame to `onStream` after decoding its field section and
acts on what comes back; `Http3MessageWriter` shows each frame it is about to write (DATA in
pieces of at most 16 KiB) and writes what comes back, encoding field sections through the
connection's QPACK encoder; the control streams' SETTINGS and GOAWAY go through `onControl`.
`State` keeps each message's order (HEADERS, DATA, trailers; interim responses first); SETTINGS
received may only become stricter, SETTINGS sent may change only in extension settings, GOAWAY,
MAX_PUSH_ID and CANCEL_PUSH are read-only, and extension frames may be added and dropped. QUIC's
flow control counts what is on the wire, whatever the interceptor makes of it.

## What stays HTTP/1-specific, and why

- **The connection loop** (`serveRequests`): waiting for the next request without holding a
  buffer (`ByteReader.awaitNext`, whose idle timeout `IdleWaits` keeps without a timer per wait;
  see below), pipelining (unread requests wait in the buffer), and answering unparseable request
  heads. An HTTP/2 connection reads frames and starts a thread per stream instead.
- **Connection-wide CONNECT interception** (`interceptOrTunnel`, `intercept`). An HTTP/1
  `CONNECT` that is intercepted turns the whole connection into TLS and serves the decrypted
  requests with the same loop, or with `Http2Connection` when the client negotiates `h2`. The
  session's requests go to the `CONNECT` target (`mitmHostAndPort`; without TLS in a plain HTTP
  session), unless a filter gives one an absolute URI it did not arrive with (`redirected`:
  map_remote, a script assigning `req.uri`). That request goes to the URI's server, over TLS for
  `https://`, with a server connection keyed by its own target (`Mode|host:port`), so pooling,
  HTTP/2 to servers and `Host` follow the new server; the session's ALPN mirroring still applies to
  it. A reverse proxy's requests leave its upstream the same way. Absolute `https://` URIs outside
  interception (forward requests, client replay, `h2c` streams) are fetched over TLS too, with the
  MITM manager's server trust when one is configured. Under HTTP/2, `CONNECT` is per stream, and an
  intercepted one gets a `ClientConnection` of its own over the stream (above), which runs the same
  `interceptOrTunnel`. The `h2c`
  preface is recognized only as the first bytes of a plain connection.
- **`101 Switching Protocols`.** HTTP/2 and HTTP/3 have no upgrade. Their WebSockets use extended
  `CONNECT` (RFC 8441, RFC 9220), and so does CONNECT-UDP (RFC 9298). The bridge translates
  handshake fields/status and uses the same relay and frame hooks.
- **The PROXY protocol header**, which is read when the connection starts.

## Stats: `ProxyStats`, `ProtocolStats` and `QuicStats`

`ProxyStats` resolves every metric of the proxy once, when it starts, from its `StatsRegistry`
(`StatsRegistry.NOOP` without metrics, whose metrics do nothing): the `http`, `listener`,
`tls_inspector` and `cluster` stats, and `ProtocolStats`' holders, one field each for the HTTP/2
and HTTP/3 codecs by direction, transparent QUIC, SOCKS, MASQUE, tunnels, WebSockets and each hook
family. Code counts through those fields: an endpoint keeps its direction's codec stats
(`Http2Endpoint.stats`, `Http3Endpoint.stats`), a server connection its cluster, a session its
hook stats. A hook's call is timed only with metrics on (`HookStats.start` returns 0 otherwise).

QUIC is counted per connection, not per packet: the quic module keeps a connection's counts as
plain fields (`QuicConnection.stats()`), and `QuicStats`, one per scope (`downstream`,
`transparent`, `masque`, `upstream`), observes the endpoints (`QuicServer.observe`,
`QuicClient.observe`) and adds a connection's counts to the registry when it closes. It is the only
stats class that needs the quic module, so `ProxyStats` keeps the scopes as plain objects
(`quicScope`), and only HTTP/3 code makes them (`QuicStats.of`). `QlogWriter` writes the qlog files
(`Http3Options.qlogDirectory`): the `TransportConfig` of every QUIC endpoint the proxy makes gets
its sink (`QlogWriter.sink`), and `QuicStats` closes a connection's file when it ends, so it
observes the endpoints with qlog on even without metrics. CONNECT-UDP flows (`UdpFlow.countInto`)
and transparent QUIC relays (`QuicFlows.endRelay`) also count their datagrams in fields of their
own, added when they end.

## Tracing: `FlowTracer`

A `FlowTracer` (`withTracer`, `DefaultHttpProxyServer.tracer`) is asked for a `FlowTrace` first
thing in `handleRequest`, before the trackers' snapshot, authentication and the filters, so a
request id it adds is seen by all of them; the trace is kept on the `Exchange` and on the
`ClientFlowContext` (`FlowContext.trace()`, reset by `startExchange`). The exchange logic tells it
of each attempt to reach the server: `connect` starts one per candidate of the route and ends it
when the candidate fails; `exchange` starts one when the connection was at hand (a pooled or
reused connection, a stream on a shared HTTP/2 or HTTP/3 connection), and ends it however `send`
ended (a `StaleConnection` ends it before the retry starts the next). Each attempt says whether
the proxy speaks TLS to the server (the exchange's `Mode.TLS`, or a stream of an HTTP/2 or HTTP/3
connection), and `send` reports the connection's real protocol (`upstreamRequest`) before the
request goes out, so a tracer never guesses the scheme from a port. `traceUpstream` runs right
after `stripRequestHeaders` on every request head written upstream, the `CONNECT`s to chained
proxies and through hops included, so a tracer's headers survive the stripping and say whether it
happened. Every record that reaches `flowEnded` goes to the tracer first (`flowEnded(FlowRecord)`),
which builds the record even without trackers; `FlowRecord.trace()` carries the trace, and its
request id becomes the record's unique id. With `FlowTracer.NOOP` every call is skipped behind one
comparison. The `microproxy-otel` module implements the hook.

## Reverse tunnels: `TunnelHandshake`

The relay and agent of [issue #94](https://github.com/mahmoudimus/MicroProxy/issues/94) open a
tunnel with an HTTP/1.1 upgrade, after which the connection carries HTTP/2 with the roles swapped.
`TunnelHandshake` is the codec for that upgrade and nothing else:

- `writeRequest` (agent): `GET <path> HTTP/1.1` with `Host`, `Connection: Upgrade`,
  `Upgrade: microproxy-tunnel/1`, `Authorization: Bearer <token>` (left out without a token) and
  `MicroProxy-Backend: <name>`. A field it could not send as given is an `IllegalArgumentException`.
- `readRequest` (relay) reads the head one byte at a time up to CRLFCRLF, never through a buffering
  reader, so the bytes after it stay in the stream; at most `maxHeadBytes` are read (431 past
  that). `parse(byte[])` validates a head a listener has already read. Both require `GET` of the
  exact path (404 otherwise, 405 for another method) over HTTP/1.1, CRLF line ends with no other CR,
  LF or control character but HTAB, no obs-fold, one `Host`, no body, `microproxy-tunnel/1` in
  `Upgrade` with the `upgrade` option in `Connection` (426 otherwise) and exactly one
  `MicroProxy-Backend` that is a lower-case DNS label (`[a-z0-9][a-z0-9-]{0,62}`).
  `Head.bearerToken()` gives the token; checking it is the authenticator's job. `Head.toString()`
  prints `<redacted>` for `Authorization` and `Proxy-Authorization`, so logging a head does not
  log the token.
- `writeAccept` sends the `101`; `writeRefusal` sends 400, 401, 403, 404, 405, 426, 429, 431 or
  503 built from the status alone, so a refusal (and the fixed `HttpParseException` messages) never
  repeats the agent's token or backend.
- `readResponse` (agent) reads the relay's head the same way, so the relay's HTTP/2 preface stays
  in the stream. Interim `1xx` heads before it (`100`, `103` from a front end) are skipped (RFC 9110
  section 15.2) and count toward `maxHeadBytes`; another final status is a `RefusedException`
  carrying it, and a `101` must upgrade to exactly `microproxy-tunnel/1`.
- `checkStream` (relay) validates the same request made over HTTP/2: an extended `CONNECT` whose
  `:protocol` is `microproxy-tunnel`, with `microproxy-tunnel-version: 1` (a `:protocol` is a token,
  so it cannot carry the `/1`). `checkRequest` is what an agent checks before it sends either form.

## Reverse tunnels: `TunnelListener` and `TunnelRegistry`

(Agents of google/inverting-proxy: see the section after this one.)

A relay with a tunnel port (`RelayOptions.tunnelPort() >= 0`) gets a `TunnelListener` as its
`TunnelService` (`DefaultHttpProxyServer.tunnelService`). It binds the port on the listener's address, and runs each connection on a
virtual thread of its own: TLS as the server (`RelayOptions.tls()`, else the listener's
`SslContextSource`; plaintext only with `allowPlaintextForTests`, otherwise the constructor
throws), then `TunnelHandshake.readRequest`, then the `TunnelAuthenticator`. It refuses with 401
when the authenticator returns null or throws, and with 403 when the principal's backend is not
the one the request names. Then it answers `101` and hands the socket to `TunnelRegistry.adopt`.

- **Head timeout.** Everything before the `101`, the TLS handshake included, runs under the request
  head timeout. The read timeout is set to it, and a timer closes the socket at the deadline, so an
  agent that sends a byte now and then is cut off too.
- **Attempts per address.** `Attempts` keys them by `TunnelListener.key`: the IPv4 address, or
  the IPv6 address's `/64`. It counts failures in one-minute windows, and upgrades in progress.
  A window starts at the address's first failure. Refusals count, and so do malformed heads,
  timeouts and failed TLS handshakes. A `429`, a `503` (the relay is stopping) and an upgrade
  that succeeded do not count.
  - Before it asks the authenticator, an upgrade takes one of its address's attempts
    (`Attempt.charge`), which counts as a failure unless a `101` gives it back (`refund`).
    Concurrent upgrades therefore see each other, and the authenticator is asked at most
    `maxUpgradeAttemptsPerAddress` times per window for failing credentials.
  - Once an address reaches the limit, the listener answers it `429` until the window ends.
  - The accept loop admits at most `maxUpgradeAttemptsPerAddress` upgrades in progress per
    address (`admit`), and closes any connection beyond that before its TLS handshake, uncounted.
  - Entries are kept in a `LinkedHashMap` ordered by window start. Each call drops the windows
    that ended from the front, so no call scans the table. An entry with upgrades in progress gets
    a fresh window instead. Past `MAX_TRACKED_ADDRESSES` (16,384) the oldest entry is forgotten.
- **Agents on the user listener.** With `RelayOptions.sameListener()`, the relay gets a
  `TunnelListener` even without a tunnel port (then `start()` binds nothing; a relay with neither
  gets none, and `start()` refuses it with `UnsupportedOperationException`). `ClientConnection`'s
  HTTP/1 loop (`serveRequests`) checks each request head before `handleRequest`: any request
  that upgrades to `microproxy-tunnel/1` (`TunnelHandshake.isUpgrade`), at any path and with any
  method, goes to `TunnelListener.acceptUpgraded` with the listener's socket (TLS already done)
  and TLS session, so no tracer, tracker, authenticator, filter or route sees it, and an agent
  that asks at another path gets `404` from `TunnelHandshake.check` (405 for another method), as
  on the tunnel port, its token never forwarded. The authenticator gets the session as a
  `PeerlessSession`, whose peer certificates throw `SSLPeerUnverifiedException`: a client
  certificate the listener asked for (`withAuthenticateSslClients`) was verified against the
  users' trust, never `agentTrust`, so `CertificateTunnelAuthenticator` (which checks no chain)
  must not accept it. Bytes the parser read
  past the head would be lost to the tunnel's HTTP/2, so they are refused `400`. From there it
  is the tunnel port's path in `upgrade` (`TunnelHandshake.check` in place of `readRequest`, the
  same attempts, a head-timeout timer that bounds the authenticator). The connection is
  `handedOff` from before that call, and no longer if the tunnels did not take it, so
  `ClientConnection.close` never cuts a tunnel already listed. A connection closed meanwhile gets
  no `101`. Any other request
  whose normalized path is the tunnel path, on HTTP/1, HTTP/2 or HTTP/3, is answered `404`
  (`NR`, details `tunnel_path`) in `handleRequest`, right after the health check, before
  authentication and the filters.
- **Streams (RFC 8441).** `Http2Connection.onHeaders` gives an extended `CONNECT` with that
  `:protocol`, on a listener that takes agents (`ClientConnection.tunnels()`), to
  `openTunnelStream` before any exchange starts: a thread of the stream's own runs
  `TunnelListener.acceptStream`. `tunnelsTake` recognises it before the limits on headers are
  applied (`HeaderListSizeException.protocol`), so one over them is an agent's `431`, which counts.
  Its frames skip the frame interceptor (`Http2Endpoint.Stream.agents`, `ofAgent` for those that
  come once it has ended), and its flow has no account of bytes, so they are the connection's.
  `upgrade` is one method for the three ways in, which differ in their `Door`: `PortDoor`,
  `ListenerDoor` and `StreamDoor`.
  - The stream stays open until the tunnel's socket closes, so its thread waits for that
    (`StreamDoor.awaitEnd`): `finishStream` would reset it.
  - `Http2StreamChannel.claimAgent` decides under `stateLock` whether DATA, an end or a reset came
    before the answer, right before the attempt is given back: what comes later is the tunnel's.
  - `Http2Connection.widen` gives an accepted tunnel's stream the connection's window, and the
    connection as much more. The relay's reader inside the tunnel writes too (PING answers,
    `WINDOW_UPDATE`), so an agent that lets it write nothing stops it reading. The bytes it leaves
    unread then use up the tunnel's extra window, not the other streams'. When the tunnel ends, the
    extra is a `windowDebt`, kept back from the credit that comes due or given to the next tunnel.
    At most `MAX_WIDE_TUNNELS` have it.
  - `refusedTunnel` ends a connection with as many refusals as an address may have failures.
  - On the tunnel port, `h2` in ALPN leads to `serveHttp2`: a `ClientConnection` on the
    listener's thread, not among the server's connections, whose streams all go to `acceptStream`,
    with no interceptor and no trackers. Its `PortConnection` has an attempt whenever it has no
    tunnel: the first stream that asks borrows it, those that ask meanwhile take their own, and the
    last one refused leaves its own to the connection. It cuts the connection when there is no
    tunnel for the head timeout, which stops at the `200` and starts again if the tunnel fails or
    ends.
  - A stop closes these tunnels first (`closeCarried`), each on a thread and all within
    `CLOSE_CARRIED_MILLIS`, since the client connections under them close before the registry does.
    Every caller waits for all of them or for the one deadline. Streams still asking are cut
    (`Door.stop`), their `RST_STREAM` on a thread of its own, since a client that stopped reading
    may hold the write lock. For the same reason `Http2Connection.closed` waits for the write in
    progress for `LAST_WRITE_MILLIS` at most, so that its frame is whole, then ends the transport
    first: closing TLS would wait for that write. `ClientConnection.closeAll` starts that time for
    every connection of a stop at once.
    A graceful stop does not wait for connections with nothing but tunnels
    (`ClientConnection.onlyTunnels`).
- **The agent's SETTINGS.** `Http2Origins.adoptTunnel` closes a tunnel whose agent has not sent its
  first `SETTINGS` within `Http2Options.settingsAckTimeout`, however it spaces the bytes.
- **The carrier.** The upgraded socket becomes a `ServerConnection` to `tunnel:<backend>`, counted
  in `server.stats.cluster(null, "tunnel:<backend>")`. Its flow context is the agent's: its
  address, and the `agentId` as the user name.
- **Client certificates.** With `RelayOptions.agentTrust()`, the handshake runs on a context of its
  own (`TunnelTls.relayContext`): a key manager that asks the `SslContextSource` for the key
  material of the handshake's SNI name, and a PKIX trust manager over the agents' CAs. After
  `SslContextSource.configure`, `TunnelListener.configure` sets `wantClientAuth`, or
  `needClientAuth` when `RelayOptions.agentCertificateRequired()`, on that socket's own
  `SSLParameters`, so the user listener, which may share the source, asks for nothing. The
  verified chain reaches the authenticator in `TunnelHello.sslSession()`;
  `CertificateTunnelAuthenticator` reads the backend from its names.

`TunnelRegistry` wraps its own `Http2Origins.forTunnels(server, keepalive, pingAckTimeout, forgotten)`:

- **Keys.** A tunnel's key is (`Http2Origins.TUNNEL_ISOLATION`, `tunnel:<backend>`). For that
  isolation, `Key` keeps the authority exactly as given. Normalized as a `host:port`,
  `tunnel:0443` would become `tunnel:443`, which is another backend's key.
- **Adopting.** `adoptTunnel` starts `Http2UpstreamConnection` (preface and SETTINGS) on the
  carrier. No exchange claimed the making of that connection. Its `adopted` callback runs under
  the origins' lock just before the connection is indexed: `TunnelRegistry.adopt` lists the
  tunnel there and counts `cx_total`, so no stream is handed out on a tunnel that the listing and
  the agent's `requests` do not know yet.
- **Streams.** `reserve` tries the tunnels with the fewest `streamCount()` first. It takes the
  counts once before sorting, and keeps list order among equal counts. Other `Http2Origins`
  instances keep their first-with-room order.
- **`stream(backend, flow, log, head)`.** Calls `Http2Origins.stream` with `waitMillis` 0, and
  calls `connectFailed` at once when it gets null. Otherwise the caller would hold a claim to make
  a connection that never comes, and other requests for the backend would wait on it.
  `hasAgents(backend)` tells "no agent" (503 `UH`) apart from "every agent full".
- **`stream(backend, avoid, flow, log, head, waitMillis)`.** What a user request takes
  (`ClientConnection.tunnelStream`). It calls `Http2Origins.tunnelStream`, which reserves a stream
  on the least-loaded tunnel other than `avoid`'s carrier, then on `avoid`'s, and claims no
  connection's making. When the backend has agents but all are full, it looks again after pauses
  of 1 ms doubling to 20 ms until `waitMillis` ends, because a tunnel signals nothing when a stream
  ends. It stops at once when the backend has no agent left. `waiting()` counts the requests in
  that loop, for tests.
- **Members and affinity.** Each backend's `Members` (guarded by the origins' lock) map ring
  members (`<instance>@<agent>`, or `#<n>` for a tunnel without an instance) to their tunnels,
  with a `version` changed when `adopt` lists a tunnel or `forgotten` (called by
  `Http2Origins.forget` for a tunnel it listed: GOAWAY, close) drops one. Versions come from one
  counter for the registry: a backend's `Members`, its ring with them, is dropped once it has no
  tunnel and no upgrade under way, and the next one's versions never equal an earlier's. A paused tunnel
  (SETTINGS_MAX_CONCURRENT_STREAMS 0) stays a member. A request with a hash (`RequestHash`) takes
  the ring of the current version, made outside the lock one at a time per backend (an older
  snapshot never replaces a newer ring), then `Choice` compares the version under the lock and
  picks one member's tunnels. A changed version, or a picked tunnel gone unusable before its
  reservation (forgotten there, under the lock, so the version changes: `retryAfterMiss`), makes
  the request look again once; the second look falls back
  to the least-loaded tunnel. A member without room is a miss, not a retry.
- **Admission.** `admit` counts an upgrade against `RelayOptions.maxTunnels(backend)` and
  `maxTunnelsPerAgent()` (per identity, over all backends) before the `101`; `TunnelListener`
  answers 503 and counts `cx_overflow` when either is reached. The `Admission` passes to `adopt`,
  which lists the tunnel in its place, or goes back on any failure. `adoptTunnel` lists no tunnel
  that is not `usable()` under the lock: its reader may have read a GOAWAY or the end of the
  stream before. A tunnel leaves its member when it is forgotten, but counts until it closes:
  `Http2Origins.remove` tells `forgotten` again once `isClosed()`.
- **Stopping.** `close` is terminal. `Http2Origins.closeAll` closes the tunnels it lists, and the
  registry then those it does not, going away with streams still open; `forgotten` counts each out
  as it closes. An upgrade stays in `TunnelListener.handshaking`, whose sockets a stop closes, until
  its tunnel is listed, so a stop also ends one waiting for its agent's SETTINGS.
- **`snapshot()`.** Lists the open tunnels for the admin: backend, agent id, remote address, when
  it connected, streams, whether it is going away, and the streams handed out on it (`requests`).
  The admin's `/tunnels` shows it, and `/listeners` the tunnel port as `<name>_tunnel`.
- **Stats.** `reverse_tunnel.<backend>.*` (`ProtocolStats.ReverseTunnelStats`, bounded by
  `ProtocolStats.ReverseTunnels` as clusters are). The `microproxy_tunnel_backend` tag rule runs
  right after `envoy_cluster_name`, before the rules that read the end of a name
  (`replies.<reply>`, ...), so a backend called `replies` keeps its tag. `adopt` counts
  `cx_total`; `stream` counts
  `rq_total` for each stream it hands out and `no_agent` when it hands out none and the backend
  has no agent, which is when `ClientConnection.noTunnelStream` answers 503 `UH`, so
  `ClientConnection` counts nothing itself. `cx_active` and `rq_active` are gauges read from the
  open tunnels. `TunnelAgent` counts `cx_total` and `reconnects` on the agent.

`Http2UpstreamConnection.tunnel` is set for connections of `Http2Origins.forTunnels` alone:

- A tunnel is never coalesced and never closed for being idle.
- On the timer it sends a PING once `keepaliveInterval` has passed since the last one was answered.
- When a PING goes unanswered for `pingAckTimeout`, it closes the connection. `close` then calls
  `origins.remove`, as a GOAWAY does, so the dead agent takes no new streams.
- The tick runs at least every quarter of the shorter of the two durations.

### The agent: `TunnelAgent` and `TunnelDialer`

`TunnelAgent` is the agent's `TunnelService`. `start()` runs `AgentOptions.connections()` loops,
each on a virtual thread: dial, upgrade, serve, wait, again. Loop `i` has a home relay,
`i % relays`: it dials its home first, and after each failed dial the next relay in turn. While
it serves a tunnel away from home, `returnHome` dials the home relay at the backoff's pace; once
that works, the away tunnel gets `stopGracefully` and finishes on a thread of its own, and the
loop serves the new one. A single shared round-robin counter would leave every tunnel on the
relay that stayed up after another restarted.

- `TunnelDialer` is the only place an agent makes a socket: TCP with the server's connect timeout,
  then `Tls.clientHandshake` with the agent's `SSLContext` (the JVM default without one), the relay
  host as SNI, ALPN `http/1.1` (after `h2` with `AgentOptions.http2()`) and HTTPS endpoint
  identification. Client certificates and dialing
  through an outbound proxy belong here, not in the loop.
- When the relay chose `h2`, `TunnelHttp2.open` asks on a stream, under one deadline for the relay's
  `SETTINGS` and its answer, and returns the stream as a `StreamSocket`, which is served as the
  upgraded socket is. It is a small client of its own on the codec: `Http2UpstreamConnection` is
  for users' requests, with their trackers, limits and client profile. Its reader is a thread apart
  from the tunnel's, which also writes and would wait for a `WINDOW_UPDATE` that it alone could
  read.
- With `AgentOptions.clientKeyMaterial()`, `TunnelDialer` dials with `TunnelTls.agentContext`: a
  key manager that offers that one certificate whenever the relay asks, whatever CAs the relay
  names, and the trust of the agent's context (`SslContexts.trustManagerOf`; `AgentOptions.build`
  refuses a context whose trust is unknown).
- With `AgentOptions.via()` (and a relay that `noProxy()` does not match), `TunnelDialer` connects to
  the proxy instead, with TLS to it for `https://` (`viaTrust()`, never the agent's own `trust()`),
  writes `CONNECT host:port` with `Proxy-Authorization: Basic` from the URI's user information,
  and reads the answer with `TunnelHandshake.readHead`, one byte at a time, so the relay's first
  TLS byte stays in the stream. The relay's TLS is then layered on that socket. `ClientConnection`'s
  chained-proxy `CONNECT` is tied to a client exchange, so this is a small writer of its own. A
  non-`2xx` answer is a `ProxyRefusedException`, which `TunnelAgent` logs at `WARNING` and counts
  as a failed dial.
- After the `101` the socket is a `ClientConnection` like an accepted one: `DefaultHttpProxyServer.serveTunnel`
  adds it to `connections` and runs it on the connection executor, so drains and graceful stops
  reach it and wait for its streams. The agent's server is in reverse mode with an h2c-only
  listener (`DefaultHttpProxyServerBootstrap.agentDefaults`), so `run()` reads the relay's HTTP/2
  preface and `Http2Connection` serves the tunnel; `reverseProxyTarget` sends every stream to the
  target. The client address of these connections is the relay's.
- `open` writes the upgrade request to `OutputStream.nullOutputStream()` before it dials: a token
  that is not `token68` is an `UnsendableException`, logged at `WARNING` as a configuration error,
  and nothing is dialed. The backend name is checked at startup (`DefaultHttpProxyServer.checkTunnels`,
  with `TunnelHandshake.isBackendName`, which allows no `_` where `TunnelPrincipal` does), and so
  is PROXY protocol on the listener, which the tunnels never carry.
- Waits: after a failure (a refused upgrade included) or a tunnel that closed, the loop waits
  `backoff.delay(failures)`. A tunnel open longer than `HEALTHY_AFTER` (10 s) resets the count to 1;
  a shorter one counts up, so a relay that accepts and closes is not dialed in a busy loop.
- `stop(drain)` stops the loops, closes sockets still dialing, sends GOAWAY on every tunnel
  (`ClientConnection.stopGracefully`) and closes what is left at the earliest deadline any call
  set. `stopAccepting()` stops the loops and leaves the tunnels open.
- The tunnel's idleness is `Http2Connection`'s: its idle timer counts any frame, PINGs included,
  so a relay's keepalive keeps a tunnel open, and a relay that goes silent gets GOAWAY after the
  idle timeout and the tunnel is dialed again.
- That timer skips connections with open streams, and does nothing with no idle timeout, so
  each tunnel also gets `ClientConnection.keepTunnelAlive` and then `Http2Connection.keepalive`:
  after `TunnelAgent.KEEPALIVE` (30 s) with no frame from the relay, the tick sends one PING
  (`Http2Endpoint.ping`), and after `PING_ACK_TIMEOUT` (10 s) more it closes the connection.

### Agent health: `BackendHealth`

With `AgentOptions.healthCheck()`, `TunnelAgent` builds a `BackendHealth` and only subscribes to
it. `BackendHealth` runs one virtual thread that probes the target every interval, each probe on
a thread of its own that is interrupted past the timeout. It counts passes and failures in a row
and calls the listener on its own thread, one change at a time, so changes reach the tunnels in
order.

- The probe (`BackendHealth.http`) reaches the target as `ClientConnection.connectVia` does, without
  an `Exchange`, filters, stats or trackers: the chained proxy manager's route for a `GET path` to
  the target (tried in order, a failed connection falling over to the next), else direct through
  `server.serverResolver` and `server.localAddress`; an HTTP proxy gets a plain target's request
  in absolute form and a `CONNECT` otherwise (`TunnelDialer.readConnectResponse` reads its answer),
  a SOCKS one `Socks.connect4`/`connect5`; the PROXY header where `connectVia` writes one. Then
  `h2c`: HTTP/2 with prior knowledge through the codec's `FrameWriter`/`FrameReader`; `https`: TLS
  with the MITM manager's `serverSslContext(host, port)` or the JVM default, ALPN `h2, http/1.1`
  when `server.http2Origins` is set (as `upstreamAlpn` offers) and none otherwise, and HTTP/2 when
  the target chose `h2`; else HTTP/1.1 written with `HttpCodec.HttpWriter`. Not mirrored: HTTP/2
  chained proxies (`ChainedProxy.http2()`) are spoken to over HTTP/1.1, and the MITM manager's
  `configureServerSocket` is not called.
- Pausing is a stream limit, not GOAWAY, which HTTP/2 makes final. `TunnelAgent.healthChanged`
  sets `ClientConnection.limitTunnelStreams` on every tunnel: 0 when unhealthy, the
  `Http2Options.maxConcurrentStreams()` when healthy. `addTunnel` gives a new tunnel the current
  limit under the same `healthLock`, before it starts, so its preface carries it.
- `ClientConnection.applyTunnelStreamLimit` hands the limit to `Http2Connection.limitStreams`
  under a lock of its own and reads the latest value inside it, so a limit set while the
  `Http2Connection` is being made is not lost.
- `Http2Connection.limitStreams` sets `streamLimit`, which the HEADERS check enforces (a stream
  over it is `REFUSED_STREAM`), and sends SETTINGS with the new value under `settingsLock`, the
  lock the preface is written under, so SETTINGS reach the relay in the order the limits were set.
  A refusal is not counted as a rapid reset while the SETTINGS that lowered the limit are not yet
  acknowledged (`settingsAcked` against `limitLoweredBy`): the relay may have sent the stream
  before it read them. Other connections never call it, so their limit and counting stay as they
  were.
- On the relay, `Http2UpstreamConnection.refusesStreams()` is true for a tunnel whose agent sent
  0, and `TunnelRegistry.hasAgents` leaves such tunnels out: a backend whose agents have all
  paused gets 503 `UH` at once instead of waiting for room and getting `UO`. `open` checks the
  limit again, under `writeLock`, which the acknowledgement needs too: a request that had its
  place before the pause is `Unprocessed`, not refused by an agent that counts it.

## Reverse proxy routes: `RouteTable` and `ClusterBalancer`

With `withReverseRoutes`, `DefaultHttpProxyServer.reverseProxy` is `ROUTES_ORIGIN`
(`http://routes.invalid`, never connected to), so every check of reverse mode applies, as for a
relay. `reverseProxyTarget` leaves the client's `Host`. After the `clientToProxyRequest` filters,
`proxyToCluster` asks `RouteTable` for the cluster: the first route that matches, and one of its
clusters drawn by weight. `RoutePath` (shared with `TunnelRouter`) is the path both routers see,
and how both find a path whose route depends on escaped slashes.

`RouteTable.route` also changes the request as its route says, before a cluster's endpoint is picked: its path
(`RouteRewrite`), `x-envoy-original-path` (a client's is removed as it arrives) and its header fields. `proxyToCluster` sets the `Host`:
`Exchange.keepsHost` says that a retry leaves it. `Exchange.routed` is the route while the request is with its cluster,
for the response's fields, which change before the filters see the head. A route without clusters gives `Answered`, and
`answerByRoute` sends it. The scheme routes match is fixed as the request arrives (`Exchange.clientScheme`).

`JwtAuthentication` checks JSON Web Tokens. `serveRequest` calls `arrived` before the tracer and the trackers: it notes
the tokens, takes those in the URL out, and removes the fields only providers write. `authorize` runs for the route the
request arrives on, before the filters are made, and in `proxyToCluster` again if they left it on a route with another
`JwtRule` (`Exchange.jwtRule`). It sets `ClientFlowContext.verifiedIdentity`, which nothing else does. `RouteTable`
refuses a path that has another rule in another reading (`RoutePath.readings`). State belongs to a provider's
`JwtVerifier`, not to routes: its `JwksSource` and its verified tokens, which go with it.

`RouteRewrite.path` refuses what a client could not have sent: a result that is not normalized, starts with `//`, has
an escaped slash the path had not, or differs from the rewrite of the path with its escaped slashes read as slashes.

`ClusterTarget` is where the exchange goes now: its `ClusterBalancer.Lease` on an endpoint (the
count `LEAST_REQUEST` reads) and the `DestinationGuard.operator` scope for exactly that
`host:port`. `proxyToCluster` closes it however the exchange ends, so a WebSocket holds its lease
until it closes. `Exchange.clusterTarget` is null for every other request.

The cluster's name (`routedCluster`) decides what the exchange is counted in. `clusterStats` and
`requestStats` give its routes cluster's `ProxyStats.routes` (registered at start), not the
upstream's: the request's stats are its cluster's; a connection's are those of the cluster whose
request opened it (`ServerConnection.cluster`), whoever leases it later. Its breaker slots
(`UpstreamCircuitBreakers.tryAcquire` and `move` with the cluster) hold one of the cluster as a
whole too, when `CircuitBreakers.forCluster` gives it thresholds: a `Slot`'s `whole`, released
with it. `move` within the cluster passes `whole` on rather than taking another, and a retry
(`tryAcquireRetry`) takes one of the cluster's retries next to the endpoint's. A connection slot
keeps its cluster's until the connection closes, pooled or not.

A retry (`RetryAttempt`, or a failed connection the policy retries) calls `moveToNextEndpoint` after
its backoff, at the top of `proxyRequestHoldingSlots`'s loop. Whatever comes from `hostAndPort`
is made again there: the connection key (with the TLS identity asked for the new endpoint), whether
HTTP/3 may be used, the destination check, `Host` (unless kept, or set by a filter) and an
absolute-form target. The HTTP/2 key, pool key, breaker slots (moved by `chargeUpstream`), stats and
resolution follow `hostAndPort` in the loop by themselves. The cluster has one scheme, so the mode
stays. A stale connection's resend (`StaleConnection`) stays on its endpoint: that is no failure
of it. The client's own HTTP/1.1 connection to the new endpoint, if any, is closed, since a retry
always makes or leases one and the two would share a key.

For an `http://` endpoint through an HTTP chained proxy, the target is in absolute-form and names the
endpoint (`toEndpointForm`), never the `Host`: with `keepHostHeader` that is the client's, and the
chained proxy would go there.

`OutlierDetector.result` takes the cluster's endpoints as the group `max_ejection_percent` is of,
for results of direct connections; through a chained proxy it is the request's routes, as always.

## Groups: `GroupAnswers`, `GroupTable`, `GroupFiles`, `GroupNames`, `GroupRules`

`DefaultHttpProxyServer`'s constructor has `GroupRules.check` judge the settings first, makes its ordinary
checks. What there is:

- **Whose what is.** `Group` is only a name, and always an argument of its own: never a part of a text key, never bound to
  a thread. What it has is in `GroupSettings`, found through the public `Groups`. Ask it by `GroupAnswers` only, which takes an
  answer for what was asked and no other, and keeps nothing. Only `current` says what a group has and whether it is sealed: ask it
  for each request. `GroupTable` is all
  in memory and never changes: a reload makes another.
- **Somebody's own may hang.** `LiveSettings.groups` is the `GroupAnswers` to ask. It asks on a thread of its own, limits the time and
  the number of open questions, which a reload does not start anew, reads the answer on that thread too, and throws `NoAnswer`, which is a refusal. So ask it with none of the proxy's locks held: what is
  kept (`Http2Origins`, `retireKept`) is listed under its lock, asked about outside it, and then retired. `groupsFollow` does so after a reload, once
  that has given up `reloading`. Only a QUIC handshake holds a lock, its own connection's.
- **One spelling.** `GroupNames` brings names and servers into the form in which they are compared, with
  `DestinationHost`, as for destinations. `checkRoutes` makes each route and cluster again from the options that groups have,
  and refuses it if that is another one: an option added to them is refused without a change there.
- **Files.** What a group's file says is not trusted: there is a list of keys, and a limit on whatever costs more than its
  size. No message has a login or a secret, nor another exception's text, nor is one long. Who can write the files is trusted, and
  `KeyFiles.othersCanChange` sees to it that this is the operator. `ConfigReloader.guarded` says what a file is like and who can
  change it. `GroupFiles` asks it before each file is read, and for all of them once more at the end: they are of one moment, or
  read again. `GroupRules.read` does so for the configuration file. A mistake in the operator's is an exception; one in a
  group's own leaves the group as it was, or sealed (`problems()`).
- **Reload.** `ConfigReloader` takes the operator's file and the logins first, then the groups' own files, then the file of
  `--config`, each by a reload of its own. What is wrong with a later one keeps no earlier one out. If the operator's changes as the groups'
  are read, it begins again. In between, `GroupNames.narrowed` refuses what a group no longer has, without sealing it.
- **Binding.** `GroupConnections` binds a client connection to a group, once: over TCP before the handshake, by the ClientHello that
  `ClientConnection.bindToGroup` looks at; over QUIC after it, to what `Http3Listener.refuseNobodys` found before it chose a
  certificate (`Named`, which `QuicAdmissions` keeps for each handshake). QUIC has no tickets with groups: it would resume without that. `ClientConnection.onlyItsName` holds the rest of the handshake to that name: `HelloNames` the
  ClientHello after a HelloRetryRequest, which the JDK takes with any name or none; the `SNIMatcher` a session that is resumed, as the
  JDK compares its name only if there is one. `DeadlineInput.noHandshake` ends a
  connection whose client renegotiates.
- **Logging in.** With the direction outbound (`groupsLogIn`), `ClientConnection.loggedIn` is the one place that says whose a request is. `handleRequest` calls it
  before it reads any settings, and `LiveSettings.someones` ends a request that would be served by settings that are no group's. It takes the
  login out of the head, and the first one that is accepted binds the connection, as the last step of `login`. One login at a time is looked at until then, so there is no
  race to lose. Every request has a login of its own (`Exchange.groupLogin`), which is never the connection's: streams are those of several
  users. The watch does not close a connection for a binding that is not its own yet: that would show that the password was right.
- **One answer.** Whatever is wrong with a login, the client gets the same `407`, and the reason is only in the log line, which comes after the answer. Add no
  case that answers otherwise. There is one: `503` without an answer about the very login that was accepted last on the connection. After
  `GroupLogin.MOST_REFUSED` refusals, none of which is forgiven, a connection takes no more streams, and what was under way is given back unprocessed, right or wrong. Nobody's connection
  has `tls_handshake_timeout` for its handshake and as long again to log in. Nothing but that limit and a client's share of the connections
  bounds how often one address may guess.
- **Places for logins.** A connection that is a group's asks out of that group's places. Strangers share `GroupAnswers.LOGINS`, half the processors, since looking at a
  password may be work. `GroupTable` is asked directly: one SHA-256, also for a user who is not there.
- **Another password.** `judge` asks about the login again if the settings are others than those the request began with. A reload has every open request judged, so one that
  changes only a login needs no more; `GroupSettings` may be the same object then. The watch sees only another `GroupSettings`, which is why `Groups.byLogin` asks for one.
- **Each request.** `ClientConnection.live()` is a view of the settings with the group's routes and servers (`LiveSettings.group`),
  or one that refuses (`refused`). It asks `Groups.current` each time. `ofItsGroup` compares the host before anything else sees the
  request. It is asked again as a server is chosen and as the request is sent.
- **Each address.** `HappyEyeballs.Dial.now` judges it right before the connect, and `ClientConnection.mayGo` right before the head of a
  request is written, whether its connection was kept or made for it: an address may be another group's by then, though the server's
  name is the same. `mayGo` is the one decision before the write: it asks whose the address is once, nothing goes past it, and no answer is a refusal. So is it for
  `DestinationGuard`, whose reason is `NO_ANSWER` then: that is `503`, and no denial.
- **Where clients name the server.** With the direction outbound, `LiveSettings.outbound()` is true: there are no routes (`routes` is null) and no servers.
  `DestinationGuard.outboundVerdict` is the one place that says where a request may go: the group's list, the rules for `CONNECT`, the whole policy, and then, in
  one question, whose the name and the address are. That order matters. What is not listed costs no question, and no answer but that
  of the last step depends on the other groups: it is given as for a name that does not resolve. `admit` and `checkConnectTarget` ask it before DNS, `judge` with the
  address. `verifyGroups` and `notGroups`, which the connect, the write, the watch and a reload go through, know whether it is a `CONNECT`. No destination is ever an `Own` there:
  neither the list nor the group's `servers` exempt anything from the policy.
  A thread that serves no group is refused (`someones`), in both directions: the proxy's own settings are nobody's. So have a thread of its own carry whom it connects for (`carry`).
- **A user's connections.** `userKey` is in the keys of connections to servers, as the streams of a client's connection may be those of several users.
- **Asked together.** What a reload judges at once goes through `GroupAnswers.together()`: each question is asked once, and all who have it share the answer. So few users with many
  tunnels do not take the group's places from each other. Nothing else may share an answer: a request is judged by one that was asked for it. Answers of other `Groups` are never mixed up.
- **Ending.** `GroupConnections.watch` asks for each group that has connections, one question after the other, and `look` ends what the group
  has no more: connections, and requests in progress by the address that they are at, each address asked about once in each look. `Places` has these: a request adds an address before it asks about it, and is
  ended there only once it has been let in. Before that, the look only says there that it may not, and the request is answered as by its own refusal; once refused, nobody judges it by that
  address again, so its answer goes out whole. Only its own answers are signs of life (`Kept.answered`), not those to requests. What ends is cut first and logged then. A reload
  does not wait for the next question: `reloaded` fixes what it goes by, its own settings and the connections of that moment, before
  `reloading` is given up, and the cutting comes after.
- **What is kept.** Whatever outlives a request and is found by the name of a cluster, server or host has the typed `Group` in
  its key: `Http2Origins.Key`, `HappyEyeballs.Name`. The balancers are in the group's own `LiveSettings`. An answer of DNS is
  shared, and each request judges its addresses by its own group's rules (`DestinationGuard.groupVerdict`).
- **Watching.** A reload keeps what each file and folder that it needed was like right before it was read (`ConfigReloader.Seen`),
  a missing one too, however it ends. The watcher compares the files with that, not with what it saw itself: so nothing that
  changes around a reload is lost. One look says who can change a file, which file it is and what is read. The operator's files
  stand still apart from each group's. Only an attempt that did not learn what the files say is made again without a change.
  `GroupReloadModelTest` changes files at random between all these steps: run it with `-Dmodel.seeds=2000` after a change here.
- **Settings.** A field of the bootstrap is in `ALLOWED`, in `DEFAULT_ONLY`, or refused whatever it holds;
  `GroupRulesTest` holds both lists to the real fields. Put a new setting into `ALLOWED` only if nothing one group does can
  show through it to another. `right` looks closer at those that can hold more than one kind of thing, a protocol policy is
  made again as routes are, and `PARTS` lists the fields of the other classes: one that gets another is refused until it is
  there. `FLAGS` and `KEYS` refuse by name before a value is read, or a file, a folder or a connection is made.
  A key may have no effect to see: so settings of a file without groups take none afterwards (`fileWithoutGroups`).

## A relay's user requests

A relay (`withRelay`) serves its users as a reverse proxy does: `DefaultHttpProxyServer.reverseProxy`
is `RELAY_ORIGIN` (`http://relay.invalid`, never connected to) and `keepHostHeader` is on, so every
check of reverse mode applies unchanged to its user requests. They are made origin-form
(`reverseProxyTarget`), keeping the user's `Host`; `proxyToTunnel` gives one without a `Host` the
backend's name, so the agent never sees `tunnel:<backend>` as `:authority`. A `CONNECT` goes down
a tunnel of the backend its host routes to (`connectThroughTunnel`: a bare `CONNECT
<backend>:<port>` stream, built by `tunnelOverHttp2` with `proxy` null, carrying the relay's trace
context and none of the user's fields; the agent's answer, `403` for a port it does not allow, reaches
the user), never to the host it names, so MITM never engages:
`DefaultHttpProxyServer.mitmManager` is null, and the admin's
`mitm` feature false. There is no CONNECT-UDP (`connectUdpTemplate` is null; a relay that sets
`withManInTheMiddle` or `withConnectUdp` logs a warning). HTTP/3 is served in the `REVERSE` role,
without datagrams, next to the TLS listener only, and TCP responses advertise it in `Alt-Svc`.
The admin's `reverse_proxy` feature stays false.

`handleFilteredRequest` sends them to `proxyToTunnel` instead of the upstream, after the
`clientToProxyRequest` filters. It asks `DefaultHttpProxyServer.tunnelRouter` (`TunnelRouter`,
built from `RelayOptions.routes()`) for the backend: the first route that matches, else
`RelayOptions.defaultBackend()`. A flow route (`Route.Flow`) takes the backend a filter or script
asked for in `ClientFlowContext.requestedBackend` (`FlowContext.requestTunnelBackend`, a script's
`ctx.tunnel_backend`), which `startExchange` clears. The router removes the routing headers (`MicroProxy-Backend` and
those header routes read) and, when a path prefix decided, sets the URI to the normalized path
(`FlowFilter.normalizedPath`, prefix stripped if asked) and query. `proxyToTunnel` sets
`Exchange.tunnelBackend`, or answers 502 (`NoRoute`) when nothing matched and there is no default,
404 (`UnknownBackend`) for a host-suffix, header or flow name that is not in
`RelayOptions.knownBackends()` and has no agent (`TunnelRegistry.hasAgents`), and 400
(`BadRequest`) for a path whose route depends on escaped slashes or for two backends in a routing
header. The HTTP cache answers before routing, from entries keyed on the URL, so
`checkTunnels` refuses a header or flow route together with a cache (`withHttpCache` or an `HttpCache`
among the filters). `proxyRequest` then differs only in how it gets its connection:

- No HTTP/3, pooled, per-client or HTTP/2-origin connection, and no chained-proxy route: the next
  hop is the agent, as an origin.
- In the attempt loop, `tunnelStream` asks `TunnelRegistry.stream`, waiting up to the connect
  timeout (at least a second) while every agent is at its `SETTINGS_MAX_CONCURRENT_STREAMS`. With
  no stream, `noTunnelStream` answers 503 `UH` (`NoTunnelAgent`) when the backend has no agent,
  else 503 `UO` (`NoConnectionAvailable`, counted as the cluster's `cx_pool_overflow`).
- A stream the agent left unprocessed (`REFUSED_STREAM`, or above a GOAWAY's last stream id) is
  sent again once, preferring another tunnel. A stream that fails after the agent may have seen
  it, such as one whose tunnel dropped, is answered 502 and not sent again.
- A streamed request body is read through a `ReplayableBody`, which keeps a copy of the bytes
  read, up to `TUNNEL_REPLAY_LIMIT` (64 KiB), so `Exchange.bodyReplayable()` holds and the request
  may go again. On the retry the attempt loop calls `rewind()`: reads return the copy, then the
  rest from the user. It also drops `Expect: 100-continue` once the user has begun sending. The
  copy is dropped past the limit, and when filters read the body piece by piece (`next()`), since
  they have seen those pieces. `send` lets a streamed body go again only when it is still kept
  after relaying: on the exchange's thread, or for a `RequestPump` once its thread has ended
  (`endedReplayable`). A pump stopped in a read from the user for 100 ms is not waited for, and
  the request is answered 502.
- A WebSocket for an agent without `SETTINGS_ENABLE_CONNECT_PROTOCOL` is answered 502 rather than
  tried on another connection, since the tunnel is the only way to the backend.

What the relay tells of the user (`ForwardedHeaders`) goes down the tunnel with `MicroProxy-Forwarded`, the
names of the fields that are as the relay set them (`TunnelIdentity.toldToTunnel`, right before the request
goes). The agent takes these for `FlowContext.getForwardedFields` and removes the field: its cache then does
as the relay's would. Without a name there, a field counts as the user's own.

User identity (`TunnelIdentity`): on a relay or an agent, `tunnelRequestArrived` runs after
authentication and before the filters are made. It removes `MicroProxy-User` (any case, and the
`_` spelling) and, on an agent with `stripAuthorization`, `Authorization`, and wraps the body so
its trailers lose them too (`StrippedTrailers`). An agent keeps `MicroProxy-User` only with
`forwardUser` on a request from one of its tunnels (`ClientConnection.agentTunnel`, set by
`TunnelAgent.serve`). `serveRequest` gives every exchange its own `ClientDetails`, so that a name a filter sets is that
exchange's; `sessionOf` hands a CONNECT's to its session. On a relay, `tunnelRequestArrived` gives the exchange's flow its own
`ClientDetails` (`ClientFlowContext.exchangeUser`, cleared by `startExchange`), starting as
`Exchange.streamUser`, which `authenticateStream` records for an HTTP/2 or HTTP/3 stream, else the
connection's authenticated user, else none: a name a filter sets stays that exchange's, never a
later one's on the connection nor a concurrent stream's. After routing picks the backend (for both `proxyToTunnel` and `connectThroughTunnel`),
`authorizeTunnelBackend` enforces `TunnelRouter.access(backend)` (`RelayOptions.Access`): `Public`
skips authentication, while `Authenticated` and `Users` authenticate via
`TunnelRouter.authenticateUser` when `RelayOptions.userAuthenticator()` is set (adapting a 2-arg
`ProxyAuthenticator` to read RFC 7617 HTTP Basic from `Authorization` instead of
`Proxy-Authorization`, and invoking custom `authenticate(HttpRequest, FlowContext)` overrides as
written; otherwise using the filter-set `ClientDetails` user), recording
the accepted user on the exchange's own `ClientDetails` and answering origin-style `401`
(`WWW-Authenticate`) or `403` without opening a tunnel stream. `proxyToTunnel` sets the field to that
user, and `proxyRequest` sets it again after the `proxyToServerRequest` hook; a name outside
ASCII goes as its UTF-8 bytes (`TunnelIdentity.fieldValue`). The flow records the
backend (`ClientFlowContext.tunnelBackend`, in `proxyToTunnel`) and the agent
(`TunnelRegistry.agentId` of the stream's connection, in `tunnelStream`); an agent's tunnel
records its backend and `tunnel-<n>@<relay>`.

## A name's addresses: `HappyEyeballs`

`DefaultHttpProxyServer.resolve` gives `Addresses`: all of a name's, of which `DestinationGuard`
judged the first. `connectVia`, `HealthProbes` and `TunnelDialer` hand them to a `Race`, whose
`connect` returns the one connected socket. The caller's thread tries the first address, and the
next as each fails. A timer (`Tls.afterDelay`, reset with each address) starts a virtual thread
that does the same while an attempt hangs. `Race.lock` guards the queue and the winner; sockets are
closed outside it, and closing one is what ends its connect. Every address but the first is judged
right before its attempt, on whichever thread that is: `DestinationGuard.carry` takes the caller's
scopes there. `remembered` only orders the addresses of the lookup at hand, so it can neither add
one nor let one past the judge.

## Notes for later

- CONNECT-UDP to an upstream MASQUE proxy (HTTP/3 chained proxies).
- QUIC stream hooks that open streams of their own, which `QuicSession` would pair as it pairs the
  peers' streams.
- `ALTSVC` frames (RFC 7838 section 4) from HTTP/2 servers are dropped by the frame reader, as a
  frame type the codec does not deliver; forwarding them would need the h3 filtering `Alt-Svc`
  headers get (`AltSvc`).
- `AllocationTest` guards the allocation per small keep-alive request (about 4 KB with its
  allocation-free client; the 4.7 KB in [Architecture](../../../../../../../docs/architecture.md#why-virtual-threads-instead-of-netty) includes a simple benchmark client's own); the
  HTTP/2 additions cost HTTP/1 requests nothing.

## Inverting-proxy agents: `InvertingProxyListener`, `InvertingProxyExchanges`, `InvertingProxyExchange`

- **The port.** `TunnelListener` owns an `InvertingProxyListener` when `RelayOptions.invertingProxy()`
  is set, starts it with itself, and closes it with the last tunnels: while the relay drains, its
  agents need calls, on new connections too, for the requests in progress. It shares the tunnel port's TLS
  (`TunnelListener.secured`) and `Attempts`. Each connection is a `ClientConnection` served by
  `serveInvertingProxy`: HTTP/2 when ALPN says `h2`, else an HTTP/1.1 loop. `agentsOnly()` keeps
  trackers, the drain of user connections and the `isStopping` refusal of streams away from it,
  and `http2Options()` gives it a connection window with room for every stream's.
- **A call.** `Connection.serve`: path and method, then the authenticator, before a byte of a body
  is read. Until a call is accepted the connection is an attempt in progress of its address, and
  the first calls are asked one at a time (`Connection.first`); after that only refusals count.
- **The states.** `InvertingProxyExchanges`: one lock per backend; WAITING, LISTED, FETCHED,
  ANSWERING, DONE, each step once. The fetch binds an exchange to an agent. An agent counts as
  present while it polls and for `ABSENT_NANOS` after.
- **The bytes.** Each exchange has two `BytePipe`s of 64 KiB: the user's side writes the request to
  one, the fetch's handler reads it; the answer's handler writes the response to the other, the
  user's side reads it. The user's side is an `InvertingProxyExchange`, a `ServerConnection` over a
  `StreamSocket` on the pipes, so the proxy's own writer, parser, limits and timeouts apply. It is
  `multiplexed()` (never pooled), `retryable` never, `takesExpect()` false (the relay answers `100`).
- **Cuts.** `Exchange.onCut`/`cutDone` hold what ends each of the agent's calls while it runs, run
  under `cutLock` so that a cut never reaches the next call on the connection. `close(hasAll)`
  ends the user's side: with the whole response read, the answer may end by itself.

