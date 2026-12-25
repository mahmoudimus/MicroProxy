# WebSockets

Watch, change, drop or add WebSocket messages in both directions, also inside HTTPS that the proxy opens. Scripts do the
same with [`on_websocket_frame` and `on_websocket_message`](scripting.md#websocket-examples).

## WebSocket frames and messages

<div class="mp-tabs" markdown>

**Lambda**

```java
var filters = HttpFilters.builder()
        .onWebSocketMessage((message, fromClient) -> {
            if (!message.isText()) return message;                          // pass it on
            String text = message.text();
            if (fromClient && text.contains("\"password\"")) return null;   // drop it
            return message.withText(text.replace("staging.example", "prod.example"));
        })
        .build();

MicroProxy.bootstrap()
        .withManInTheMiddle(new CertificateAuthorityMitmManager(ca))        // for wss://
        .withFiltersSource(filters)
        .start();
```

**A class**

```java
public class Rewrite implements HttpFilters {
    @Override
    public WebSocketMessage filterWebSocketMessage(
            WebSocketMessage message, boolean fromClient) {
        if (!message.isText()) return message;                          // pass it on
        String text = message.text();
        if (fromClient && text.contains("\"password\"")) return null;   // drop it
        return message.withText(text.replace("staging.example", "prod.example"));
    }
}
```

</div>

It works the same whether each side uses HTTP/1.1, HTTP/2 or HTTP/3. Compressed messages arrive as plain text.

### Pick a hook

A message may be split into several frames. Unless you care about frames, use the message hooks.

| To | Hook | In the builder |
|---|---|---|
| change or drop whole messages | `filterWebSocketMessage` | `onWebSocketMessage` |
| answer a message, or send more than one | `filterWebSocketMessages` | |
| change or drop single frames, pings and closes included | `filterWebSocketFrame` | `onWebSocketFrame` |
| only watch frames | `webSocketFrameReceived` | |

- Return the message or frame, a changed copy, or `null` to drop it.
- Each direction has a thread of its own, so a hook may be called for both at once.
- If no filter overrides any of these, the proxy passes the bytes on unread.
- If a hook that may change or drop throws, both sides get a close with code 1011
  ([When a hook fails](filters.md#when-a-hook-fails)). What `webSocketFrameReceived` throws is only logged.

### Answer a message, or add one

`filterWebSocketMessages` returns a list. Each message goes to the server if its `fromClient()` is true, and to the
client otherwise:

```java
@Override
public List<WebSocketMessage> filterWebSocketMessages(
        WebSocketMessage message, boolean fromClient) {
    if (fromClient && message.isText() && message.text().equals("ping")) {
        return List.of(WebSocketMessage.text("pong", false));     // answer it here
    }
    return List.of(message);
}
```

<details markdown>
<summary>What messages and frames offer</summary>

| | Read | Change or create |
|---|---|---|
| `WebSocketMessage` | `type()` (`TEXT` or `BINARY`), `payload()`, `text()`, `length()`, `fromClient()` | `withText`, `withPayload`, `withFromClient`, `WebSocketMessage.text(...)`, `binary(...)` |
| `WebSocketFrame` | `opcode()`, `isFinal()`, `isMasked()`, `payload()`, `payloadAsText()` | `withText`, `withPayload`, `WebSocketFrame.text(...)`, `binary(...)`, `close(code, reason)` |

LittleProxy's `webSocketFrameReceived(Supplier<byte[]>, boolean)` still works. It gets each frame's raw bytes, where
LittleProxy gave raw TCP reads.

</details>

<details markdown>
<summary>Order of the hooks, control frames and splitting</summary>

- With both kinds of hook, each frame goes through `filterWebSocketFrame` first. The message is joined from what that
  returned, and a dropped frame adds nothing.
- Pings, pongs and closes between a message's frames reach the frame hook, and are passed on at once.
- A message returned unchanged goes out split as it arrived. A changed one goes out as one frame.
- The proxy masks the frames it sends to the server, as the standard requires.
- Frames are joined only for filters with a message hook. Filters that only watch see compressed frames as they are,
  with RSV1 set.

</details>

### Limits

| Setting | Default | What happens above it |
|---|---|---|
| `withMaxWebSocketFrameBufferSize` | 1 MiB | The connection is closed with status 1009, if a filter may change or drop frames. One whose `takesTruncatedWebSocketFrames()` is true gets the frame without its payload, to let through or drop. |
| `withMaxWebSocketMessageSize` | 16 MiB | The connection is closed with status 1009, message too big. |

The second limit covers messages being joined and compressed frames, and stops decompression bombs. Frames out of order
and broken compressed data close the connection with 1002. So do frames that RFC 6455 forbids, when a filter may change or drop:
lengths of more than 63 bits, unknown opcodes, and bits nobody agreed on.

### permessage-deflate (RFC 7692)

Compression needs no setting. If a filter may change frames or messages, the proxy decompresses what arrives and
compresses what it sends. Other WebSocket extensions are removed from the client's offer, as the proxy could not read
their frames. A server that agrees on one all the same gets the client a `502`.

<details markdown>
<summary>How compression is negotiated and applied</summary>

- The client and server negotiate as usual, and the proxy follows what they agreed on, separately on each side.
- A message goes out compressed if its sender compressed it and the receiving side agreed to compression. One that a
  filter sends back is compressed whenever that side agreed.
- `client_no_context_takeover` and `server_no_context_takeover` are honoured in each direction.
- `server_max_window_bits` and `client_max_window_bits`: the proxy reads any window. To a peer with a window under 15
  bits, it sends Huffman coding only (`Deflater.HUFFMAN_ONLY`), which every window can decode but which compresses less.
  The JDK's compressor cannot use a smaller window.
- The offers are read from `Sec-WebSocket-Extensions`.

</details>
