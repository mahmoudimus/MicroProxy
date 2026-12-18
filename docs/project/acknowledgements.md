# Acknowledgements and license

The code MicroProxy vendors or ports, the projects that contributed ideas, and its license.

## Acknowledgements

The Zstandard decoder in `zstd-decoder` and the encoder in `zstd-encoder` were written from RFC 8878
and are tested against the reference `zstd` tool. Vendored code, with licenses and changes listed in [NOTICE](https://github.com/mahmoudimus/MicroProxy/blob/main/NOTICE) and
the `README.md` next to each copy:

- [jaybrotli](https://github.com/mahmoudimus/jaybrotli), a Brotli encoder and decoder
  (Apache-2.0; its static dictionary is the Brotli Authors', MIT), in the core.
- The Java [Starlark](https://github.com/bazelbuild/bazel) interpreter from Bazel, as extended by
  [starlarky](https://github.com/verygoodsecurity/starlarky) (Apache-2.0), in
  `microproxy-starlark`.
- starlarky's Larky runtime and Python-compatible standard library (Apache-2.0, with CPython and
  ElementTree notices in some files), in `microproxy-starlark`, as of starlarky release 1.4.1. The
  library's `.star` files are in turn ported from CPython, bazel-skylib, multidict, option,
  assertpy, luhn, backports.csv and ElementTree; each names its source in a header, and
  [`VENDORED.md`](https://github.com/mahmoudimus/MicroProxy/blob/main/microproxy-starlark/src/main/java/org/microproxy/thirdparty/larky/VENDORED.md)
  lists the versions and licenses.
- Logic ported from [mitmproxy](https://github.com/mitmproxy/mitmproxy) and
  [mitmproxy_rs](https://github.com/mitmproxy/mitmproxy_rs) (MIT): in the core, ClientHello
  parsing (from TLS records and from QUIC Initial packets), the ignore / allow host rules and the
  reverse mode specification; in
  `org.microproxy.extras`, the addons, flow filter expressions, HAR export and reading, and server
  and client replay; and for the content views in `org.microproxy.contentviews`, the schema-less
  protobuf heuristics and rendering, the gRPC view, the choice of views by priority, and the
  GraphQL, Socket.IO and form views. The ported files name their sources in their header comments,
  and the content views' test vectors run in the build.

Besides LittleProxy, these projects contributed ideas only; no code was copied:

- [baloise/proxy](https://github.com/baloise/proxy): `NO_PROXY` bypass and proxy settings from
  the environment.
- [littleproxy-response-modifier](https://github.com/MichielCM/littleproxy-response-modifier):
  declarative rewrite rules.
- [MoCuishle](https://github.com/ganskef/MoCuishle): content decoding and merged trust stores.
- [LittleProxy-mitm](https://github.com/ganskef/LittleProxy-mitm): a bounded certificate cache
  and copying IP SANs.

## License

Apache License 2.0, like LittleProxy, from which this project is derived.
