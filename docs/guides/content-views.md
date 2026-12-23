# Content views, gRPC and protobuf

See message bodies as readable text: protobuf without a schema, gRPC, JSON, GraphQL, msgpack, forms and DNS. Use it in logs, or
to decode and edit protobuf and gRPC from Java.

## In logs

```bash
java -jar microproxy.jar --mitm --log-http-view auto
```

A gRPC call then looks like this (shortened):

```text
--> POST https://api.example.com/echo.Echo/Chat HTTP/2.0
content-type: application/grpc

1: unary
2: 7  # !sint: -4
--> END POST (14-byte body, grpc view)
<-- 200 OK https://api.example.com/echo.Echo/Chat (21 ms, ttfb 9 ms, source=server)

1: UNARY
2: 7  # !sint: -4
<-- trailers
grpc-status: 0  # OK
<-- END HTTP (14-byte body, grpc view)
```

[Request logging](../observability/request-logging.md) has the other options. Scripts get the same decoders through
[`protobuf` and `grpc`](../reference/starlark-api.md#protobuf-and-grpc).

## Content views

`auto` picks the view that suits the body best. If none does, the body is shown as without views.

| View | For | Shows |
|---|---|---|
| `protobuf` | `application/x-protobuf`, `application/protobuf` and others | YAML by field number, or by [name](#field-names-from-a-descriptor-set) |
| `grpc` | `application/grpc`, gRPC-Web | each message, decompressed, and the trailers |
| `json` | JSON | indented |
| `graphql` | JSON with a `query` | the other fields, then the query |
| `msgpack` | `application/msgpack` | YAML |
| `urlencoded`, `multipart` | forms (`multipart/form-data` and others) | the fields, and files' names, types and sizes |
| `query` | requests without a body | the query parameters |
| `socketio` | paths with `/socket.io/` or `/engine.io/` | one line for each packet |
| `dns` | `application/dns-message`, and [DNS over QUIC](quic-hooks.md#quic-message-framing) | text like `dig`'s |
| `hex` | anything, when you name it | a hex dump |

From Java, without a log:

```java
ContentViews views = ContentViews.defaults();
views.render(body, ContentView.Metadata.forResponse(request, response))
        .ifPresent(r -> System.out.println(r.view() + ":\n" + r.text()));
```

`views.with(myView)` adds a `ContentView` of your own, or replaces one of the same name.

<details markdown>
<summary>Media types, details of the views, and writing one</summary>

- Protobuf: also `application/vnd.google.protobuf`. gRPC: also `application/grpc+proto`, `application/grpc-web` and
  `application/grpc-web-text`. JSON: `application/json`, `text/json` and `+json`. msgpack: also `application/x-msgpack`.
- gRPC messages may be compressed with `gzip`, `deflate` or, with `zstd-decoder`, `zstd`. `---` separates them.
- msgpack extensions show as `!ext<type>`, timestamps as instants. GraphQL batches work.
- A repeated form field is a list.
- A `ContentView` has a name, a `priority` for a body, and renders it. It gets bodies without their `Content-Encoding`. For data it
  cannot render it must throw `DecodeException` and nothing else. A view that fails is skipped.
- The classes are in `org.microproxy.contentviews`.

</details>

### Protobuf without a schema

```text
1: 150  # !sint: 75
2: hello
3: !fixed32 3.14159  # u32: 1078530000
5:
  1: 42  # !sint: 21
6: !binary 038e029ea705  # packed: [3, 270, 86942]
```

The bytes do not say what a field means. So the view shows the likely reading, and others in a comment: here field 1 is 150, or
75 if it is a `sint32`. `!binary` is neither text nor a message.

<details markdown>
<summary>How values are guessed, and limits</summary>

- **Numbers:** unsigned, signed if the top bit is set, zigzag (`!sint`), and float or double for `!fixed32` and `!fixed64`.
- **Text, message or bytes** is decided for all values of a field together: text if all are UTF-8 without control characters,
  else a message if all parse as one, else bytes. Bytes get a `packed:` comment if they read as packed varints.
- Some data fits two readings. `08 96 01` is a message with field 1 = 150, and the packed values 8 and 150. The message wins.
- A field that occurs more than once is a list. Groups are `!group`. Fields are sorted by number.
- Messages nest 64 deep at most; deeper ones stay bytes, deeper groups are an error. Bad input is a `DecodeException`.

The rules follow mitmproxy's.

</details>

### gRPC

If a call fails, its status is decoded too, details included:

```text
grpc-status: 3  # INVALID_ARGUMENT
grpc-message: invalid%20name  # invalid name
grpc-status-details-bin: CAMSDGludmFsaWQgbmFtZRo...
  code: 3
  message: invalid name
  details:
  - type_url: type.googleapis.com/google.rpc.BadRequest
    value:
      field_violations:
      - field: name
        description: must not be empty
```

Streams show each message in turn. A compressed one says so: `# gzip-compressed, 23 bytes`.

### Field names from a descriptor set

Give the proxy your `.proto` files as a descriptor set, and fields, enums and types get their names:

```bash
protoc --include_imports --descriptor_set_out=api.desc -I protos protos/*.proto
java -jar microproxy.jar --mitm --proto-descriptors api.desc --log-http-view auto
```

```java
ProtoSchema schema = ProtoSchema.load(Path.of("api.desc"));
HttpLogger logger = HttpLogger.builder().level(HttpLogger.Level.BODY)
        .contentViews(ContentViews.defaults().withSchema(schema)).build();
```

gRPC messages are matched by the request's path (`/shop.Shop/GetOrder`), protobuf bodies by the `messageType` in their
`Content-Type`.

<details markdown>
<summary>What the schema covers</summary>

- `proto` and `type` work like `messageType`.
- `sint`, `bool`, floats, packed fields and maps are shown as declared, and `Any` as the type its `type_url` names.
- Fields that are not declared, or have another wire type, are shown as without a schema.
- Extensions, default values, and options other than `packed` and `map_entry` are ignored.
- `google.rpc.Status` and its details (`BadRequest`, `ErrorInfo`, `RetryInfo`, ...), `google.protobuf.Any`, `Duration` and
  `Timestamp` are always known.
- Nothing but the descriptor set is needed at run time.

</details>

## Decode and edit in Java

```java
ProtoMessage m = Protobuf.decode(bytes);
Map<Object, Object> fields = m.toPlain();              // {1=150, 2=hello, 5={1=42}}
fields.put(2, "goodbye");
byte[] edited = Protobuf.encode(fields);

List<byte[]> messages = Grpc.messages(body, "gzip");   // split and decompress
byte[] framed = Grpc.join(messages, "gzip");           // compress and frame
Grpc.Status status = Grpc.statusFromTrailer(trailers.get("grpc-status-details-bin"));

ProtoMessage order = Protobuf.decode(bytes, schema, "shop.Order");
byte[] encoded = Protobuf.encode(
        Map.of("id", 42L, "status", "SHIPPED"), schema, "shop.Order");
```

<details markdown>
<summary>When encoding gives back the same bytes</summary>

- A decoded `ProtoMessage` encodes to the same bytes, unless the input had varints longer than needed at the top level.
- The plain form does too, if the values of each field were together, as encoders write them.
- Fixed-width values and groups stay `ProtoValue.Fixed32`, `Fixed64` and `Group` in it, to keep their wire types.

</details>
