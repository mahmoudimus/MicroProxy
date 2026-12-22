# Tunnels over QUIC: design

Part of [#253](https://github.com/mahmoudimus/MicroProxy/issues/253). Status: proposed, for review before
any code. Labels: **run** means tried with today's `quic` module on loopback, in a throwaway program;
**read** means read in the project's code; **proposed** is a choice, not a measurement. What is said of
the RFCs has to be checked against their text when building.

## 1. What it is for, and what it is not

A tunnel today is one TCP connection carrying HTTP/2. QUIC would change two things:

- **A lost packet holds up only the streams whose bytes it carried.** Over TCP it holds up every
  user of the tunnel until it is sent again.
- **A tunnel survives a change of the agent's address**, such as a NAT that forgets its mapping or a
  machine that changes networks. Over TCP every request in flight fails with `502`.

It does not reach more networks: UDP is blocked in many that pass TCP 443, and an HTTP proxy's
`CONNECT` carries no UDP. So TCP stays the default and the fallback. It may also cost more CPU per
byte, since our QUIC encrypts and acknowledges in Java. **Neither gain nor cost has been measured.**
Section 10 makes that measurement the first step, with a point at which to stop.

## 2. Three ways to do it

| | What | Verdict |
|---|---|---|
| A | Today's reversed HTTP/2 inside one QUIC stream | Small, but one stream is ordered as TCP is: loss still holds up everyone. Only the change of address is won |
| **B** | **HTTP/3 with the roles swapped, under an ALPN of our own: the relay opens the request streams** | **Recommended.** Both gains; the frames, QPACK and most of our HTTP/3 code apply |
| C | WebTransport, with HTTP inside | Needs a WebTransport stack we do not have, for the same result |

HTTP/3 itself does not allow B: RFC 9114 makes a request on a stream the server opened a connection
error, and our code enforces that (Http3UpstreamConnection.onRequestStream, **read**). A separate
ALPN is what makes it another protocol. An IETF draft describes the same swap as "Reverse HTTP/3"
with the ALPN `h3-reverse` ([draft-bt-httpbis-reverse-http](https://datatracker.ietf.org/doc/draft-bt-httpbis-reverse-http/)).
It expired; the last version found is of October 2023. Its name is not to be used (proposed): ours adds a
handshake that names a backend and carries a credential, so the two would not work together.

The library can do B as it is (**run**): with Retry on and a client certificate required, the server
side opened 1,500 bidirectional streams (IDs 1, 5, 9, ...), 100 at a time, 20 kB each way, all
intact, while the client side moved to a new port once by migration and once as a NAT rebinding
does. A connection with an idle timeout of 5 s and a keep-alive of 1 s was still open after 8 s
without traffic.

## 3. The protocol

ALPN `microproxy-tunnel/1`, QUIC version 1 or 2, TLS 1.3. The agent is the QUIC client.

1. **Start.** Both sides open a control stream with `SETTINGS`, and their QPACK streams, as in HTTP/3.
2. **Ask.** The agent opens the one bidirectional stream it may ever open (stream 0) with the same
   extended `CONNECT` as over HTTP/2: `:protocol: microproxy-tunnel`,
   `microproxy-tunnel-version: 1`, `authorization`, `microproxy-backend`, and optionally
   `microproxy-agent-instance`.
3. **Accept.** The relay answers `200` and both leave the stream open. A refusal has the same status
   as over HTTP/2, after which the relay closes the connection: one attempt for each connection. Until
   the `200` the relay opens no request stream, and an agent that sees one closes the connection.
4. **Serve.** The relay opens a bidirectional stream for each user request. On these the relay is
   the HTTP client and the agent the server; frames, trailers, `1xx`, WebSockets (RFC 9220) and plain
   `CONNECT` for TCP are as in HTTP/3.
5. **End.** The end or reset of stream 0 ends the tunnel, with everything on it.

What has to differ from HTTP/3, because of the swap:

- **GOAWAY from the agent** names the first request stream it did not process, so an ID of 1 mod 4.
  Our validator insists on 0 mod 4 (Http3StreamValidator, **read**), so `http3-codec` needs a second
  mode. The relay sends those requests again on another tunnel, as today.
- **GOAWAY from the relay** means "I am leaving": the agent dials another, and in-flight streams finish.
- **Pausing.** An agent whose backend is unhealthy sends `SETTINGS_MAX_CONCURRENT_STREAMS` 0 today,
  and the limit again later. Neither QUIC nor HTTP/3 can do that: QUIC's stream limit only grows, and
  HTTP/3 sends `SETTINGS` once. So there is one frame of our own on the agent's control stream:
  `TUNNEL_CAPACITY` (type 0x4d50, proposed), a varint with the requests it takes at once. It is sent
  before anything is served and at every change; 0 pauses. A request that crosses it is reset with
  `H3_REQUEST_REJECTED` and goes to another agent, as `REFUSED_STREAM` does now.

QUIC's own stream limit stays as the hard bound, at the same number. The relay counts against
`TUNNEL_CAPACITY` and never opens a stream that would have to wait for QUIC's credit unseen.

## 4. Who may open a tunnel

The relay's `TunnelAuthenticator`, unchanged: token, client certificate, or both.

- **Before the credential.** UDP source addresses can be forged. Retry is on for this port (proposed),
  so an address is proven before the TLS work and before it counts towards the limit on attempts.
  `ServerConfig.maxConnections` bounds the rest, and the request head timeout runs from the first
  packet to the credential, as on TCP.
- **No 0-RTT and no session tickets** on this port. Early data can be replayed, and a replayed
  credential is what we must not accept. Without resumption the client certificate is always the one
  of this handshake.
- **An address that changes later** does not count as a new attempt, and does not change who the
  agent is. Access logs and `/tunnels` show the current address.

Two gaps in our API (**read**), both about TLS that is not the JDK's:

- `TunnelHello.sslSession()` is an `SSLSession`, which QUIC has none of, and
  `CertificateTunnelAuthenticator` reads the certificate from it. Proposed: `TunnelHello` also gives
  the peer's certificates, filled on every transport, and the session is null on QUIC.
- `AgentOptions.trust(SSLContext)` cannot be used, since an `SSLContext` does not reveal its trust
  manager. Proposed: a new `trust(X509TrustManager)`, which serves both transports. An agent with a
  custom `SSLContext` alone and QUIC on does not start, with a message that names the option.
  Silently using the JVM's default trust instead would be a security error.

The relay's certificate comes from `SslContextSource.getKeyMaterial`, as for the HTTP/3 listener; a
source without it cannot serve this port, and the relay says so at the start.

## 5. Where it listens

The relay's tunnel port, the same number on UDP, when `RelayOptions.quic(true)` is set (off by
default). Not on the users' HTTP/3 listener in the first version: agents there would share its
limits, tickets and 0-RTT settings with users.

A load balancer in front must keep a connection on one relay. One that hashes addresses and ports
sends an agent whose address changed to another relay, which does not know it; the tunnel then ends
as a TCP one does. The guide has to say so: behind such a balancer the second gain of section 1 is lost.

## 6. The agent

`AgentOptions.quic(mode)`, off by default:

- `PREFER`: dial QUIC first; if there is no connection within 3 s (proposed), dial TCP. After such a
  failure this relay is dialled over TCP for 10 minutes (proposed), then QUIC is tried again at the
  next dial. A working TCP tunnel is not replaced for that.
- `ONLY`: never TCP. For tests, and where TCP must not be used.

A refusal by the relay (`401`, `403`, `429`, `503`) is an answer, not a blocked path: no fallback. A
failed certificate check does not fall back either. With an outbound proxy, `PREFER` uses TCP and
`ONLY` does not start.

**Keeping it open.** The agent sends a QUIC keep-alive every 15 s, below the 30 s for which some NATs
keep a UDP mapping (both proposed). Both sides set an idle timeout of 30 s, which finds a dead peer:
the tunnel's own HTTP/2 PINGs have no counterpart here, and need none.

**Moving.** A NAT rebinding needs nothing from the agent: the relay follows it (**run**). Java does not
tell a program that the machine changed networks, so after 10 s without anything from the relay the
agent tries `migrate()` once to a new socket before the idle timeout ends the tunnel (proposed).

## 7. What changes in the code

**`quic/src/**`: nothing, as far as known.** Every call the design needs exists and ran, except
the drain of a server's connections, which was not tried. This matters because each change there
needs an entry in the `keccak-006` pre-release delta. If building finds one, it becomes a PR of its own.

- **`http3-codec`**: the validator's second mode (GOAWAY IDs, who sends requests on which stream), and
  the frame type.
- **The agent** serves with `Http3Connection`. It assumes that the peer opened the connection and that
  stream IDs start at 0; both become parameters.
- **The relay** sends with `Http3UpstreamConnection` and `Http3UpstreamStream`. TCP through a tunnel
  goes through `tunnelOverHttp2` and needs the same for HTTP/3.
- **The registry is the large part.** `TunnelRegistry` and `Http2Origins` keep `Http2UpstreamConnection`s
  by name (32 and 73 lines mention them or their streams, `ClientConnection` 31). They need an
  interface for what the relay asks of a tunnel: does it take streams, how many has it, reserve one,
  say goodbye, close. Choosing the tunnel with the fewest streams, affinity and the limits then work
  over both transports, and a backend may have agents of both kinds at once.

That refactoring should be its own PR, with no change in behaviour, before anything of QUIC.

Stats: the existing `reverse_tunnel.<backend>.*` count both kinds. `/tunnels` gets the transport.

## 8. What can go wrong

| What happens | What follows |
|---|---|
| UDP is blocked, silently | The agent falls back to TCP after 3 s, and remembers it for 10 minutes |
| UDP works at the handshake and is then blocked | The idle timeout ends the tunnel within 30 s; its requests get `502`; the next dial goes to TCP |
| UDP passes only small packets | The handshake needs 1,200 bytes and fails: TCP. Above that, path MTU discovery finds the size |
| The agent's address changes | Nothing, unless a load balancer sends it to another relay (section 5) |
| The relay restarts | The agent sees nothing until the idle timeout, or a stateless reset if the relay kept its reset key. TCP tells it at once. **Proposed: keep the key for the life of the process only, and accept up to 30 s** |
| One user reads nothing | Their stream stops at its window. The connection's window has to have room for every stream's, as on the inverting-proxy port, or they hold up the others |
| A flood of Initial packets | Retry answers without keeping state |

## 9. Tests

- The codec's second mode alone, with a test for each rule in section 3.
- The tunnel tests that exist (routing, affinity, limits, drain, health, identity, TCP, WebSocket,
  gRPC, cancel) run over both transports, by a parameter of `ReverseTunnelHarness`.
- Refused handshakes, a credential in 0-RTT data, a second bidirectional stream from an agent, a request
  stream before the `200`, and a `TUNNEL_CAPACITY` that shrinks while requests cross it.
- Address changes in the middle of a request, by rebinding and by migration, and a UDP path that
  stops, using a relay between the two that the test controls.
- No other implementation speaks this protocol. The frames can be checked against aioquic, which the
  interop tests have already: a small Python agent, as a second reading of section 3.

## 10. Order of work

1. **Measure first**, with a prototype that is thrown away. Over a path with 0%, 1% and 2% loss and
   50 ms round trip: the latency of small requests beside a large download, HTTP/2 over TCP against B;
   and the CPU for each gigabyte. **If small requests do not get clearly faster under loss, stop
   here.** The path comes from `tc netem` in a network namespace on the test machine, which needs
   root there; without it, a UDP and TCP relay in the test process, which is less true for TCP.
2. The registry's interface (no change in behaviour).
3. The codec, the relay's port and the agent, `ONLY` mode.
4. `PREFER` with its fallback, keep-alive, moving.
5. TCP and WebSockets through it, stats, admin, docs.

## 11. To be decided

1. **Is it wanted at all, if step 1 shows only a small gain?** The tunnel over TCP is complete, and this
   adds a second transport to keep working.
2. **Own ALPN** `microproxy-tunnel/1` rather than the expired draft's `h3-reverse`. Proposed: our own.
3. **Off by default** on both sides, with `PREFER` as the recommended setting. Proposed until it
   has been used for some time.
4. **The two API additions of section 4** (`TunnelHello`'s certificates, `trust(X509TrustManager)`).
5. **Left out of the first version:** agents on the users' HTTP/3 listener, QUIC through an outbound
   proxy (it would need CONNECT-UDP), UDP through the tunnel, and 0-RTT.
