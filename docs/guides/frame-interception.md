# Frame interception

See, change, drop or add single HTTP/2 and HTTP/3 frames on live connections. Most jobs do not need this:
[filters](filters.md) see the same requests and responses. Scripts use [`on_frame`](scripting.md#frames).

## HTTP/2 frame interception

Set one `FrameInterceptor` for the whole proxy. It gets every frame, and returns what to send in its place:

```java
import org.microproxy.frames.*;

MicroProxy.bootstrap()
        .withManInTheMiddle(new CertificateAuthorityMitmManager(ca))
        .withFrameInterceptor((frame, direction, ctx) -> switch (frame) {
            case Http2Frame.Headers h when direction == FrameDirection.TO_SERVER ->
                    h.withHeader("x-via-h2", "1");                      // change it
            case Http2Frame.Data d when direction == FrameDirection.FROM_SERVER
                    && d.text().contains("secret") ->
                    d.withText(d.text().replace("secret", "******"));   // same length
            case Http2Frame.Priority p -> null;                         // drop it
            default -> frame;                                           // pass it on
        })
        .start();
```

- **It is called from many threads at once**, so it must be thread-safe.
- **Changing a body's length** needs care. If its HEADERS declare `content-length`, fix or remove that field too, or the
  proxy resets the stream as malformed.
- **A result that breaks a rule** is rejected as a whole, and then the frame does not go on. The stream of `DATA` or
  `HEADERS` is reset, and a client's connection is closed for its `SETTINGS`. The same happens if your code throws.
- **A connection to a server is never closed for it**, as other clients may share it. `PING`, `WINDOW_UPDATE`, `RST_STREAM`,
  `GOAWAY` and a server connection's `SETTINGS` go on as they are.
- [`withHookFailureModeAllow(true)`](filters.md#when-a-hook-fails) passes every frame on instead.

### Pick a direction

The proxy has a connection of its own on each side, with its own stream ids and frame boundaries. So one request is seen
twice:

| `FrameDirection` | The frame |
|---|---|
| `FROM_CLIENT` | came from the client, and the proxy has not acted on it yet |
| `TO_SERVER` | is about to go to the server |
| `FROM_SERVER` | came from the server |
| `TO_CLIENT` | is about to go to the client |

### Which frames you may change

| HTTP/2 frame | Change | Drop | Add after it (`ctx.send`) |
|---|---|---|---|
| DATA | the payload, to any size | yes | DATA, extension frames. HEADERS (trailers) last, if the frame ends the stream. |
| HEADERS | the fields | no | HEADERS, extension frames |
| PRIORITY | all but the stream | yes | extension frames |
| RST_STREAM | the error code | no | extension frames |
| SETTINGS | received: only to make the proxy stricter. Sent: only extension settings. | no | extension frames |
| GOAWAY | the error code and debug data | no | extension frames |
| extension (`Unknown`) | everything | yes | extension frames |
| SETTINGS ACK, PING, WINDOW_UPDATE | nothing | no | nothing |

Frames are records with `with...` methods to change them.

<details markdown>
<summary>All frame types, and what the context offers</summary>

| | Types |
|---|---|
| `Http2Frame` | `Data`, `Headers`, `Priority`, `RstStream`, `Settings`, `Ping`, `GoAway`, `WindowUpdate`, `Unknown`, `PushPromise` |
| `Http3Frame` | `Data`, `Headers`, `Settings`, `GoAway`, `CancelPush`, `MaxPushId`, `PushPromise`, `Unknown` |

- `Headers` has the decoded fields, pseudo-headers included, with CONTINUATION frames folded in.
- `Unknown` is an extension frame, which the proxy otherwise discards unread.
- HTTP/2's `PushPromise` is never shown, since push is off.

`FrameContext` gives the `protocol()`, `connectionId()`, `clientAddress()`, `server()` (`host:port`, on the server's
side), `streamId()` and, if the frame belongs to a request, its `flowContext()`.

`ctx.send(frame)` adds a frame after this one, in the same direction. An outgoing one is sent next. An incoming one is
handled as if the peer had sent it. After the call has returned, it throws `IllegalStateException`.

</details>

<details markdown>
<summary>Exact rules: streams, fields, settings, flow control and threads</summary>

- **Streams.** Frames stay on their stream. Extension frames may also use stream 0.
- **END_STREAM** is the proxy's, and what you set is ignored. If the frame ended its stream, the last DATA or HEADERS
  frame of the result does. A dropped one is replaced by an empty DATA frame with END_STREAM.
- **Fields** must pass `Field.validate`: lower-case names, known pseudo-headers first, no connection fields, and no CR,
  LF or NUL in values.
- **HPACK** is safe: blocks are decoded once on arrival and encoded once on sending.
- **SETTINGS received** may lower `HEADER_TABLE_SIZE`, `INITIAL_WINDOW_SIZE`, `MAX_FRAME_SIZE` (not below 16384),
  `MAX_CONCURRENT_STREAMS` and `MAX_HEADER_LIST_SIZE`. They may clear `ENABLE_PUSH` and `ENABLE_CONNECT_PROTOCOL`. The
  proxy then uses the changed values.
- **Flow control.** Received DATA counts at its size on the wire, and sent DATA at its size after your change.
- **Rate limits** count frames as they arrive.
- **DATA the proxy sends** is shown in pieces of at most 16 KiB.
- **HEADERS that open a stream to a server** hold up that connection's other writes, so keep that call short.
- **Warnings** are logged by `org.microproxy.impl.Http2Frames`.

</details>

### Which connections it sees

- Clients in HTTPS the proxy opens, on `h2c`, and on the TLS listener. Connections to servers, with all their streams.
- gRPC in both directions at once, and `CONNECT` tunnels and WebSockets over HTTP/2, as DATA frames.
- HTTP/3 on both sides, as below.

Without an interceptor, frames cost nothing extra.

## HTTP/3 frame interception

The same interceptor sees HTTP/3 frames, as `Http3Frame`, wherever the proxy speaks HTTP/3:

- to clients of an [HTTP/3 listener](http3.md), from [transparent QUIC](transparent-mode.md#transparent-quic), and
  [inside CONNECT-UDP](masque.md#quic-inside-connect-udp-flows);
- to servers, with `--http3-upstream`.

The rules are HTTP/2's, with these differences:

| HTTP/3 frame | What differs |
|---|---|
| all | They carry no stream id and no END_STREAM. A message ends with its stream. |
| HEADERS, DATA | The result must keep the message's order: interim responses, HEADERS, DATA, trailers. |
| GOAWAY, MAX_PUSH_ID, CANCEL_PUSH | You can only read them. |
| SETTINGS received | You may only make the proxy stricter. |
| extension and reserved (grease) frames | You may change, drop and add them. |

<details markdown>
<summary>Settings, flow control and field compression</summary>

- SETTINGS received may get a smaller QPACK table, field section or blocked-streams limit. ENABLE_CONNECT_PROTOCOL and
  H3_DATAGRAM cannot be turned on.
- SETTINGS sent may change only in extension settings.
- QUIC's flow control counts what is sent after your change.
- Fields are decoded through QPACK before you see them, and encoded again after. QPACK's state never depends on your
  code.
- `ctx.streamId()` is the stream's QUIC id. From a stream's first frame on, `flowContext()` is its request's.

</details>

<a id="http3-frames"></a>

### HTTP/3 frames outside the proxy

If you relay HTTP/3 streams yourself, `Http3FramePipeline` runs a `FrameInterceptor` over their bytes, by the same
rules. It needs only the `http3-codec` jar (`Http3FramePipeline.available()`).

```java
Http3FramePipeline pipeline = Http3FramePipeline.builder(interceptor)
        .direction(FrameDirection.FROM_CLIENT)            // whose frames these are
        .build();
pipeline.controlStream(2, clientControlStream, out);      // stream type, SETTINGS, ...
pipeline.encoderStream(clientQpackEncoderStream);         // if it uses QPACK's table
pipeline.requestStream(0, requestStream, rewritten);      // HEADERS, DATA, trailers
```

It writes field sections with QPACK's static table only, so its output needs no encoder stream.
