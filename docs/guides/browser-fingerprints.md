# Browser fingerprints

A browser profile makes the proxy's connections to servers look like Chrome's or Firefox's: TLS, HTTP/2, HTTP/3 and
request headers. Use one when servers or CDNs treat the proxy differently from a browser because of how it connects.

## Look like Chrome

Profiles are set in Java, and need an [interception CA](mitm.md):

```java
BrowserProfile chrome = BrowserProfile.chrome156();

HttpProxyServer proxy = MicroProxy.bootstrap()
        .withManInTheMiddle(new CertificateAuthorityMitmManager(ca, chrome.sslContext(null)))
        .withFiltersSource(chrome.filtersSource(true))      // its headers and User-Agent
        .withHttp3Upstream(true)                            // HTTP/3, as browsers use it
        .withHttp3Options(Http3Options.builder().upstreamProfile(chrome).build())
        .start();
```

To test it, open a page that shows fingerprints, such as `tls.peet.ws`, through the proxy. It should report the values
below.

| Profile | Browser | JA4 | JA4 over QUIC |
|---|---|---|---|
| `chrome156()` | Chrome 156.0.8078.48, macOS | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `q13d0312h3_55b375c5d22e_178839b6cec1` |
| `firefox159()` | Firefox 159.0, macOS | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `q13d0315h3_55b375c5d22e_dc5437974b47` |

Each was made from recordings of the browser, and is tested against them.

| Layer | Set by |
|---|---|
| TLS and HTTP/2 | `sslContext(trust)`; `null` trusts the JDK's CAs |
| request headers and User-Agent, and no `Via` | `filtersSource(true)`; `false` keeps the client's User-Agent |
| QUIC and HTTP/3 | `Http3Options.upstreamProfile` |
| Encrypted Client Hello (ECH) | [`sslContext(trust, ech)`](#ech) |

**Leave HTTP/3 on.** Browsers move to it where a server offers it. Without it, those servers see a browser that never
does.

<details markdown>
<summary>HTTP/2 and JA3 fingerprints</summary>

| Profile | Akamai HTTP/2 fingerprint |
|---|---|
| `chrome156()` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| `firefox159()` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` |

- **Chrome's JA3 changes on every connection**, in the browser too, as it shuffles its TLS extensions. JA4 sorts them.
- **Firefox's JA3 is fixed:** `9d42e90b0225e779f03141ddcd699df2` for a new connection, and
  `a55f6cb044839f48d371a56323ed22ef` for one that resumes a session.

</details>

## What it does not change

- **The client's own headers**, unless you use `filtersSource`. The browser's headers then come first, and the client's
  others follow in their order.
- **`accept-encoding`** is never added: a client that did not ask for compression could not read the answer.

## Different browsers for different servers

HTTP/2 follows the `SSLContext`. A `MitmManager` that returns other contexts for other servers gives them other
browsers. [Your own manager](mitm.md#interception-per-client-connection) must also return `MitmServerHandshake.DEFERRED`
from `preferredServerHandshake()`. The server is then offered what the client offered. `CertificateAuthorityMitmManager`
does this by itself ([more](mitm.md#server-tls-failures)).

<details markdown>
<summary>Other ways to set it</summary>

- `Http2Options.upstreamProfile` sets one HTTP/2 profile for every connection.
- Any program that takes a client `SSLContext` can use `BrowserProfile.sslContext`, not only MicroProxy.
- `withLittleProxyCompatibility()` uses `EAGER`, but a `CertificateAuthorityMitmManager` with a profile stays
  `DEFERRED`. An `EAGER` you set yourself is kept, with a warning.

</details>

<a id="certificates-with-trust-anchor-ids"></a>

## When a certificate's issuer is missing

Some servers send Chrome a shorter certificate chain, as it says which CAs it knows (Trust Anchor IDs). Over QUIC,
Google's send only their own certificate. The JDK does not know the CA in between, so the check fails. Do one of these:

- Start Java with `-Dcom.sun.security.enableAIAcaIssuers=true`, and it fetches the missing certificate.
- Give `sslContext` a trust manager that has it.

## ECH

ECH hides the name of the site in the first message to the server. The proxy needs each server's `ECHConfigList`, and
your `EchConfigProvider` returns it:

```java
SSLContext context = chrome.sslContext(null, ech);
```

- The proxy looks up nothing itself. A usual source is the server's DNS `HTTPS` record, from a resolver you trust.
- For other servers it sends what the browser sends without ECH (GREASE).
- A server that rejects ECH fails the handshake with `EchRejectedException`. It has new configurations to try, but
  nothing is tried automatically.

<a id="how-it-works"></a>

## What is copied, layer by layer

<details markdown>
<summary>TLS over TCP</summary>

- The first message has the browser's cipher suites, extensions, GREASE values and key shares (X25519MLKEM768 and
  X25519). It also has ALPS, certificate compression, Trust Anchor IDs and GREASE ECH.
- The proxy answers what that message invites: ALPS, KeyUpdate, session tickets, and certificates compressed with
  Brotli, zlib or, with the `zstd-decoder` module, zstd.
- TLS 1.2 is used when a server picks it: ECDHE or RSA key exchange with AES-GCM or ChaCha20-Poly1305, extended master
  secret and session tickets. CBC suites are offered, as the browser does, but refused if picked.
- `setEnabledCipherSuites` limits what is accepted. It does not change what is sent. The JDK's
  `jdk.tls.disabledAlgorithms` applies too ([Trust settings](../security.md#trust-settings)).
- Only with Firefox: delegated credentials, P-521, a smaller `record_size_limit`, and SHA-1 signatures in TLS 1.2 where
  the JDK allows them.
- When a session resumes, `pre_shared_key` comes last. Firefox then leaves out `session_ticket`.

</details>

<details markdown>
<summary>HTTP/2</summary>

- SETTINGS in order, the first WINDOW_UPDATE, pseudo-header order, the first stream's number and `te: trailers`.
- The priority in HEADERS: for each request, with Firefox.
- The proxy keeps to what it announces: windows, HPACK table size and stream limits are the browser's.

</details>

<details markdown>
<summary>QUIC and HTTP/3</summary>

| | Chrome | Firefox |
|---|---|---|
| ClientHello | in shuffled pieces, among PING and PADDING frames | cut in the server name, second half first |
| first packet number | 1 | random |
| first packets | 1250 bytes, padded inside | 1252 bytes on IPv4 and 1232 on IPv6, padded after |
| QUIC version 2 | not listed | listed; the server may move to it |

- The transport parameters and connection ID lengths are the browser's too. So are HTTP/3's SETTINGS, GREASE frame,
  PRIORITY_UPDATE, pseudo-header order and late QPACK streams.
- Each connection has a UDP socket of its own, as a browser's does.
- Firefox announces `reset_stream_at`, so the proxy accepts RESET_STREAM_AT frames then. With Chrome they close the
  connection with `FRAME_ENCODING_ERROR`.

</details>

## Keeping profiles current

Browsers change every few releases. A profile is data, made from recordings:

| Script in `scripts/fingerprints/` | Records |
|---|---|
| `CaptureBrowser.java` | the TLS hello and the start of HTTP/2; with `page`, the priority of every request |
| `CaptureQuic.java` | the first QUIC packets |
| `CaptureH3.java` | HTTP/3's control stream and first request |

The tests compare the profiles with the recordings in `quic/src/test/resources/fingerprints/`.
