# Reverse tunnels

Serve a backend that accepts no inbound connections through a public MicroProxy relay: an agent
next to the backend dials out to the relay, and the relay sends user requests back down that
connection as HTTP/2 streams. The relay and the agent are two modes of the same MicroProxy binary.
The idea comes from [google/inverting-proxy](https://github.com/google/inverting-proxy), carried on
a reversed HTTP/2 connection instead of HTTP polling. Use this page to run a relay and its agents;
serving a backend that MicroProxy can reach directly is described in
[Reverse proxy](reverse-proxy.md).

**Status:** in development, tracked in
[issue #94](https://github.com/mahmoudimus/MicroProxy/issues/94). Nothing on this page is in a
release yet. A section that says *Planned.* describes a part that is not built;
[Status by phase](#status-by-phase) lists what each phase delivers.

## Protocol

An agent opens a tunnel on one connection that it dials, in four steps:

1. **Dial.** The agent opens TLS to the relay, offering ALPN `http/1.1`.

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

3. **Accept.** The relay checks that the credential is valid for the backend named, and answers:

    ```http
    HTTP/1.1 101 Switching Protocols
    Connection: Upgrade
    Upgrade: microproxy-tunnel/1
    ```

    Otherwise it answers with an error status and closes the connection: `400` for a malformed
    request, `401` for a missing or wrong credential, `403` for a credential that belongs to
    another backend, and `429` when the address has made too many attempts. A refusal never
    echoes what the agent sent.

4. **Swap roles.** On the same connection, after the `101`, the relay is the HTTP/2 client and
    the agent is the HTTP/2 server. The relay sends the connection preface and opens one stream
    per user request; the agent answers each stream from its backend. Both sides read the
    HTTP/1.1 heads byte by byte, so none of the HTTP/2 bytes that follow are consumed by the
    handshake.

The agent's HTTP/2 settings govern the tunnel: `SETTINGS_MAX_CONCURRENT_STREAMS` bounds how many
requests the relay may send it at once, and `SETTINGS_ENABLE_CONNECT_PROTOCOL` lets WebSockets
cross as RFC 8441 extended `CONNECT` streams. Request and response bodies stream both ways under
HTTP/2 flow control, and trailers, and so gRPC, cross unchanged.

Why an HTTP/1.1 upgrade rather than HTTP/2 from the start:

- It passes through load balancers and corporate proxies that pass WebSockets.
- The relay authenticates the agent before any HTTP/2 starts.
- An agent that can reach the relay only through an outbound proxy can tunnel to it with
  `CONNECT`.

Compared with inverting-proxy's polling (`agent/pending`, `agent/request`, `agent/response`), a
request costs one stream instead of three HTTP round trips and a poll cycle, bodies are streamed
instead of serialized inside other messages, and WebSockets need no polling shim or injected
JavaScript.

## Relay

Planned.

## Agent

Planned.

## Routing

Planned.

## Several agents and draining

Planned.

## Authentication

Planned.

## User identity

Planned.

## TCP

Planned.

## Observability

Planned.

## Configuration

Planned.

## Security

Planned. The design commits to these properties:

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

- **Phase 1, tunnel core:** planned. The upgrade handshake and the role swap, one backend, token
  authentication, the agent forwarding through reverse mode, and reconnects.

- **Phase 2, routing and several agents:** planned. Routing by host, path and hook, several agents
  per backend, draining on agent shutdown and while the backend is unhealthy, stats and the admin
  listing.

- **Phase 3, authentication:** planned. TLS client certificates, user identity forwarding,
  per-backend access rules, external authorization.

- **Phase 4, TCP:** planned. TCP through the tunnel to allow-listed ports.

- **Phase 5, QUIC transport:** planned. A tunnel ALPN in which the relay opens bidirectional
  streams carrying HTTP/3 framing, since HTTP/3 forbids server-initiated request streams.

- **Phase 6, inverting-proxy compatibility:** optional, and last. The relay speaks
  inverting-proxy's agent protocol, authenticated, so its existing agents can use a MicroProxy
  relay.
