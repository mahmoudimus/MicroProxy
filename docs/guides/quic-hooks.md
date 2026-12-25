# QUIC stream hooks

See, change, drop or add what QUIC connections carry when it is not HTTP/3, such as DNS over QUIC. HTTP/3 goes to
[filters](filters.md). Scripts use the [`on_quic_*` hooks](scripting.md#quic-hooks).

## Intercepting QUIC stream by stream

QUIC reaches the hooks through [transparent QUIC](transparent-mode.md#transparent-quic), or inside
[CONNECT-UDP](masque.md#quic-inside-connect-udp-flows) with `--masque-intercept-quic`. Both need the `quic` and
`http3-codec` jars.

```java
MicroProxy.bootstrap()
        .withTransparent(true)
        .withTransparentQuicPort(8443)
        .withManInTheMiddle(new CertificateAuthorityMitmManager(ca))
        .withQuicInterceptor(new QuicInterceptor() {
            @Override
            public byte[] streamData(QuicStreamMessage msg, QuicStreamContext stream) {
                if (msg.fromClient()) return msg.data();                // pass it on
                return msg.text().replace("secret", "******").getBytes(UTF_8);
            }

            @Override   // drop large datagrams
            public byte[] datagram(QuicDatagram datagram, QuicContext ctx) {
                return datagram.length() > 1000 ? null : datagram.data();
            }
        })
        .start();
```

- **The interceptor must be thread-safe.** Each direction of each stream has a thread of its own.
- **A read is not a message.** `streamData` gets whatever arrived, up to 16 KiB. To see whole messages, use [message
  framing](#quic-message-framing).

### Which connections

| Client offers | Without an interceptor | With one |
|---|---|---|
| no `h3`, such as `doq` or `hq-interop` | passed on untouched | goes to the hooks |
| `h3` | served as HTTP/3 | served as HTTP/3 |
| anything, to a host named with `--quic-hosts` | intercepted stream by stream | goes to the hooks |

The [ignore and allow rules](mitm.md#ignoring-and-allowing-hosts) come first.

`--quic-hosts` (`withQuicHosts(...)`, `quic_hosts`) takes regular expressions, searched for in the server's host name
and the SNI, which counts only for its own server, as for [`--ignore-hosts`](mitm.md#ignoring-and-allowing-hosts). **Filters and frame hooks do not see the HTTP/3 of these hosts.**

### Pick a hook

| Hook | When |
|---|---|
| `quicStart` | the connection is open on both sides |
| `streamOpened` | a stream is open on both sides |
| `streamData` | bytes arrived. Return those to pass on, or `null` to drop them. |
| `streamMessage` | a [whole message](#quic-message-framing) arrived |
| `datagram` | a datagram arrived. Return its payload, or `null` to drop it. |
| `streamFinished` | a side finished sending on a stream |
| `streamReset`, `streamStopped` | a side reset a stream, or asked the other to stop sending |
| `quicEnd`, or `quicError` | the connection ended, or failed. Never both. |

To add data, call `stream.send(fromClient, bytes)` or `ctx.sendDatagram(fromClient, bytes)`. It goes out as if that side
had sent it, and does not pass through the hooks.

<details markdown>
<summary>What the contexts offer</summary>

- `QuicContext`: `connectionId()`, `clientAddress()`, `flowContext()`, `host()`, `port()`, `serverAddress()`, `sni()`,
  `alpn()`, and `masque()`, which is true inside CONNECT-UDP.
- `QuicStreamContext` adds `streamId()` (the client's), `serverStreamId()`, `bidirectional()` and `clientInitiated()`.

</details>

<details markdown>
<summary>How connections, streams and errors are passed on</summary>

**Connections**

- The proxy connects to the server first, from a UDP socket of its own, with the client's SNI and ALPN protocols. It
  checks the server's certificate as for [HTTP/3 servers](http3.md#http3-to-servers).
- Then it answers the client, with a certificate its CA issues for the SNI and the protocol the server chose. Datagrams
  are taken only if the server takes them.
- When one side closes, the other is closed with the same application error code and reason.
- `quicError` means that a connection timed out, was reset, or failed with a transport error.

**Streams**

- A stream one side opens is opened on the other side, of the same kind and in order, once the peer's limit allows it.
  The two ids are usually the same.
- A FIN, and a reset with its code, are passed on.
- For STOP_SENDING, the other side is asked the same, and the stream is reset towards the side that asked.
- If `streamData` or `streamOpened` throws, [the stream is reset](filters.md#when-a-hook-fails). If `quicStart` or
  `datagram` throws, the connection is closed.
- Bytes added inside a `streamData` call in the same direction follow the message.

**Flow control** is end to end. A direction is read only as fast as the other side takes its bytes, and the proxy keeps
at most one read. The windows are `Http3Options.streamReceiveWindow` and `connectionReceiveWindow`.

</details>

## QUIC message framing

Many protocols put a length or a line end around each message. The proxy can cut their streams into whole messages and
give them to `streamMessage`, without the length. What you return gets a correct length again.

DNS over QUIC needs no settings. This answers blocked names with `0.0.0.0`:

```java
Set<String> blocked = Set.of("ads.example", "tracker.example");
bootstrap.withQuicInterceptor(new QuicInterceptor() {
    @Override
    public byte[] streamData(QuicStreamMessage msg, QuicStreamContext stream) {
        return msg.data();                                   // streams without framing
    }

    @Override
    public List<QuicMessage> streamMessage(QuicMessage msg, QuicStreamContext stream) {
        DnsMessage dns = msg.dns();
        String name = dns.questions().getFirst().name().toLowerCase(Locale.ROOT);
        if (msg.fromClient() || !blocked.contains(name)) return List.of(msg);
        List<DnsMessage.ResourceRecord> answers = dns.answers().stream()
                .map(r -> r.type() == DnsMessage.A
                        ? r.withData(DnsMessage.Address.of("0.0.0.0")) : r)
                .toList();
        return List.of(msg.withDns(dns.withAnswers(answers)));
    }
});
```

- Return `List.of(msg)` to pass the message on, other messages to replace it, or `null` or an empty list to drop it.
- To answer a message yourself, return one with `msg.withFromClient(false)`. It goes to the side that sent `msg`.
- Scripts use [`on_quic_message`](scripting.md#quic-hooks).

### Choose a framer

`--quic-framing` (`quic_framing`, `withQuicFraming(QuicFraming)`) takes `key=framer` rules. This needs the
`microproxy-starlark` `-all` jar, for the script:

```bash
java -jar microproxy.jar --port 8080 \
    --transparent --transparent-quic-port 8443 --mitm --script doq.star \
    --quic-framing doq=u16,myproto=varint,*=none --quic-max-message-size 65537
```

A key is a host name (`dns.example.com`, or `*.example.com` with the names below it), an ALPN protocol, or `*`. A host
wins over a protocol, and both over `*`. The default is `doq=u16`, and `doq=none` turns it off.

| Framer | Each message is |
|---|---|
| `u16` | a two-byte length, then the payload: DNS over QUIC, DNS over TCP |
| `u32` | a four-byte length, then the payload |
| `varint` | a QUIC variable-length integer as the length, then the payload |
| `lf` | a line that ends with a line feed. A carriage return before it stays in the payload. |
| `crlf` | a line that ends with a carriage return and a line feed |
| `none` | not framed: `streamData` sees the reads |
| `script` | cut by a script's [`quic_message_length(data)`](scripting.md#quic-hooks) |
| your own `MessageFramer` | cut by your Java code: `framing.withRule("myproto", framer)`, or `withFramer(name, framer)` |

**On framed streams, `streamData` is not called.** A stream is framed if a rule gives it a framer and the interceptor
overrides `streamMessage`, or the script defines `on_quic_message`. Other streams go to `streamData` as before.

### Messages that are too large

A message over the limit, or bytes a framer cannot read, reset the stream on both sides. The connection and its other
streams go on.

| | Default | Flag |
|---|---|---|
| Largest message | 1 MiB | `--quic-max-message-size` |
| Error code of the reset | 2 | `--quic-message-error-code` |

<details markdown>
<summary>Reading and writing messages</summary>

- `QuicMessage` has `data()`, `text()`, `fromClient()`, `streamId()`, `alpn()` and `timestamp()`. The copies are
  `withData`, `withText`, `withFromClient` and `withDns`.
- `dns()` reads the payload as an `org.microproxy.dns.DnsMessage`: header, questions and records. A, AAAA, NS, CNAME,
  PTR, DNAME, MX, SRV, TXT and SOA records have typed data. It writes names compressed.
- `protobuf()` and `protobuf(schema, type)` decode protobuf, as the [content views](content-views.md#content-views) do.
- `render()` gives a text for logging, with the best content view. DNS looks as `dig` shows it (the `dns` view).

</details>

<details markdown>
<summary>Edge cases of framing</summary>

- A hook that throws, or returns a payload the framer cannot frame, resets the stream. For `u16`, that is more than 65535
  bytes.
- `u16` and `u32` lengths are big-endian. `varint` is written in its shortest form.
- A message too large is noticed as soon as its length arrives, or when its line end does not come in time.
- Bytes left when a side finishes its stream, not a whole message, reset it: no hook has seen them.
- `QuicStreamContext.send` writes bytes as they are, not framed.
- A direction keeps at most one message's bytes and one read. Without framing or a message hook, nothing is kept.
- Datagrams are whole messages already, and go to `datagram` (`on_quic_datagram`).
- The largest message includes its length or line end. In Java it is `QuicFraming.withMaxMessageSize`, and in a
  properties file `quic_max_message_size`.
- The error code is `withErrorCode`, or `quic_message_error_code`. The default is DNS over QUIC's `DOQ_PROTOCOL_ERROR`.

</details>

## Limitations

- The hooks cannot open streams of their own, and do not see QUIC frames.
- If the server cannot be reached, the connection is dropped, not passed on.
- Sessions are not resumed, and there is no 0-RTT. The proxy cannot tell what in the streams is safe to replay.
- All streams of a connection use the same framer.

<details markdown>
<summary>Slow servers, and what framers and hooks are not told</summary>

- A slow server delays the client's handshake, and the client may send its first packets again.
- If some streams start with a stream type or a header, write a framer of your own.
- Framers keep nothing between calls. A script's framer gets all the bytes kept so far each time.
- The hooks are not told when framing resets a stream.

</details>
