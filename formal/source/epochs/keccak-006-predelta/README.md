# keccak-006 pre-release delta

keccak-006 seals the released 0.10.0 tree (`b80932f3`, tree `8231287a`). Any change to a
sealed or pinned input fails `keccak-current-epoch` until the next release gets its own epoch.
This directory lets one reviewed, byte-pinned delta through without changing keccak-006 or its
selection.

`delta.py materialize` creates a detached worktree of `HEAD`. For every path in the delta file it
checks the current bytes and the 0.10.0 bytes against their pinned SHA-256 values, then writes the
0.10.0 bytes back (or removes a path the release does not have). Nothing else in the view changes,
so the unchanged keccak-006 `prepare`/`check` that runs on it still rejects any undeclared drift.
The workflow pins `delta.py` by a SHA-256 literal and `pre-release.json` by `KECCAK_PREDELTA_SHA256`, set once in
`formal-security.yml`. The keccak-004 historical preparation (`.github/actions/keccak-historical`) also pins
current-checkout inputs that the delta declares (`NativeShake.dfy`, for one), so it runs on the same view.

## What this does and does not establish

- The view establishes that the checkout equals the keccak-006 subject everywhere except the
  declared paths.
- The declared paths' new bytes are established by the jobs the delta file names:
  `dafny-hkdf-source-traces`, `dafny-shake-source-traces` and the `ci.yml` test job.
- No released artifact contains the new bytes yet, so there is no whole-artifact qualification of
  them. The next release epoch seals them and this delta is deleted.

## Current delta: `pre-release.json`

| Path | 0.10.0 | Current | Change |
| --- | --- | --- | --- |
| `formal/dafny/hkdf/Hkdf.dfy` | `caea4393…` | `4ff0be35…` | HKDF array entry points |
| `quic/.../verifiedhkdf/HkdfBridge.java` | `ddd8d59f…` | `1c2af742…` | HKDF array entry points |
| `quic/.../verifiedhkdf/VerifiedHkdf/__default.java` | `e0301697…` | `4d44ac80…` | HKDF array entry points |
| `quic/src/test/.../HkdfArrayInputTest.java` | absent | `36da9075…` | HKDF array entry points |
| `formal/crypto/NativeShake.dfy` | `97a25d13…` | `d1873d96…` | NativeShake ghost source traces |
| `formal/crypto/NativeMlKem.dfy` | `267ba21d…` | `9cf8bbcf…` | binds the ghost trace results of NativeShake and NativeCodec; binds the ghost trace results of NativeShake, NativeCodec, NativeSampling and NativeJdkHash; NativeMlKem ghost source traces; binds the ghost trace results of NativeShake, NativeCodec, NativeSampling and NativeJdkHash; binds the ghost trace results of NativeShake and NativeCodec; binds the ghost trace results of NativeShake, NativeCodec, NativeSampling and NativeJdkHash; binds the ghost trace results of NativeShake and NativeCodec; binds NativeShake's ghost trace results |
| `formal/crypto/native_shake_domain.dfy` | `0029621e…` | `f066e510…` | binds NativeShake's ghost trace results |
| `formal/source/ShakeOwnership.dfy` | `3ed874d0…` | `53f0b631…` | binds NativeShake's ghost trace results |
| `quic/.../quic/tls/TlsConfig.java` | `dc173c40…` | `5e547008…` | secp256r1 last in the default groups |
| `quic/src/test/.../DefaultGroupOrderTest.java` | absent | `9f5e44b0…` | secp256r1 last in the default groups |
| `formal/crypto/NativeCodec.dfy` | `b25e91ee…` | `0a013302…` | NativeCodec ghost source traces |
| `formal/crypto/native_codec_domain.dfy` | `64ed991f…` | `17dc6c88…` | binds NativeCodec's ghost trace results |
| `quic/.../quic/QuicConnection.java` | `4c4bf8a9…` | `5d39b0a3…` | server validates the path from its preferred address (stats Javadoc); RFC 9369 version_information defaults and 0-RTT connectEarly coalescing (#258); local limit of the idle timeout; opening a stream takes a timeout; a send window that grows with the congestion window; a limit on how long a stream write waits |
| `quic/.../quic/connection/Connection.java` | `4e25d6b8…` | `0cf638a7…` | server validates the path from its preferred address; FFM UDP ECN socket and QUIC ECN recovery (#257); RFC 9369 version_information defaults and 0-RTT connectEarly coalescing (#258); QUIC v2 key update label; client Handshake PTO: the Finished in both datagrams; server follows a client that rebinds in the handshake; local limit of the idle timeout; a send window that grows with the congestion window |
| `quic/src/test/.../MigrationLoopbackTest.java` | `a3403530…` | `92b39a7a…` | server validates the path from its preferred address |
| `quic/src/test/.../connection/MigrationTest.java` | `f3ba6f26…` | `a952a28e…` | server validates the path from its preferred address; close #116 MUST gaps and Handshake-PTO rebind deadlock; review fixes for #116 MUST gaps; RFC 9369 version_information defaults and 0-RTT connectEarly coalescing (#258); client Handshake PTO: the Finished in both datagrams; key update tests run from a seed |
| `quic/src/test/.../connection/Pair.java` | `530179f1…` | `79973343…` | server validates the path from its preferred address (bytes and datagrams per endpoint address); FFM UDP ECN socket and QUIC ECN recovery (#257); key update tests run from a seed |
| `quic/.../quic/connection/RemoteCidQueue.java` | `61fe0df2…` | `35aea7ee…` | server validates the path from its preferred address (unused IDs, for spent probe IDs) |
| `formal/crypto/NativeSampling.dfy` | `c6c9eebf…` | `5b317ae3…` | NativeSampling ghost source traces (declared releases) |
| `formal/crypto/NativeJdkHash.dfy` | `464bd262…` | `c14bfafa…` | provider-call ghost trace axioms (public lengths) |
| `formal/crypto/native_sampling_domain.dfy` | `86a51509…` | `b98afbcb…` | binds NativeSampling's ghost trace results |
| `formal/crypto/native_kem_checks.py` | `7c0bedc9…` | `9e3651b5…` | short-sampler control anchor follows the new binding; short-sampler anchor follows the new binding; 600 s hang guard; runs on the current checkout; short-sampler anchor follows the new binding; 600 s hang guard; runs on the current checkout; mutation-control anchors follow the NativeSampling and NativeMlKem trace bindings; short-sampler anchor follows the new binding; 600 s hang guard; runs on the current checkout; mutation-control anchors follow the NativeMlKem trace bindings; missing-failure-wipe must fail only at its ZeroInts assertion |
| `formal/crypto/native_codec_checks.py` | `ad980f9c…` | `e0fe957e…` | Feed control anchors follow the trace packets and signature; 600 s hang guard |
| `formal/crypto/native_kem_domain.dfy` | `30bda846…` | `8fba0e1b…` | binds NativeMlKem's ghost trace results |
| `quic/.../quic/QuicStream.java` | `69a570d3…` | `6605b4b5…` | stream send priorities (#116 F4); reliable stream reset delivery (#116 F6); reset review fix (#116 F6); a reset or STOP_SENDING wakes the stream's blocked writer or reader; a limit on how long a stream write waits; reading the end of a stream wakes the connection; every freed stream lets the peer open another |
| `quic/.../connection/Connection.java` | `4e25d6b8…` | `0cf638a7…` | stream send priorities (#116 F4); RESET_STREAM_AT (#116 F5); compatible version negotiation (#116 F1); reliable stream reset delivery (#116 F6); server compatible version negotiation (#116 F2); tickets and tokens per QUIC version (#116 F2 review); close #116 MUST gaps and Handshake-PTO rebind deadlock; review fixes for #116 MUST gaps; FFM UDP ECN socket and QUIC ECN recovery (#257); RFC 9369 version_information defaults and 0-RTT connectEarly coalescing (#258); QUIC v2 key update label; client Handshake PTO: the Finished in both datagrams; server follows a client that rebinds in the handshake; local limit of the idle timeout; a send window that grows with the congestion window |
| `quic/.../connection/PendingStreamsQueue.java` | `007e7307…` | `60fdc03b…` | stream send priorities (#116 F4) |
| `quic/.../connection/StreamsState.java` | `590546f6…` | `4fc0e9b1…` | stream send priorities (#116 F4); RESET_STREAM_AT (#116 F5); reliable stream reset delivery (#116 F6); close #116 MUST gaps and Handshake-PTO rebind deadlock; review fixes for #116 MUST gaps; a send window that grows with the congestion window; every freed stream lets the peer open another |
| `quic/src/test/.../StreamPriorityLoopbackTest.java` | absent | `7b58c2b2…` | stream send priorities (#116 F4) |
| `quic/src/test/.../StreamPriorityTest.java` | absent | `230d0c25…` | stream send priorities (#116 F4) |
| `quic/src/test/.../StreamsStateTest.java` | `3a4fc7ba…` | `04ca8528…` | stream send priorities (#116 F4); close #116 MUST gaps and Handshake-PTO rebind deadlock; stopping a reset stream credits its unread bytes once |
| `quic/.../connection/Recv.java` | `93aaebca…` | `32e716e7…` | RESET_STREAM_AT (#116 F5); reliable stream reset delivery (#116 F6); stopping a reset stream credits its unread bytes once |
| `quic/.../connection/TransportConfig.java` | `55d2aaa2…` | `cb9e6c65…` | RESET_STREAM_AT (#116 F5); reliable stream reset delivery (#116 F6); FFM UDP ECN socket and QUIC ECN recovery (#257); RESET_STREAM_AT with aioquic |
| `quic/.../frame/Frame.java` | `3c05d2e3…` | `e492c1c2…` | RESET_STREAM_AT (#116 F5) |
| `quic/.../frame/FrameDecoder.java` | `eeae54c8…` | `3e3bc9c8…` | RESET_STREAM_AT (#116 F5) |
| `quic/.../frame/FrameType.java` | `c16eea93…` | `23d8f895…` | RESET_STREAM_AT (#116 F5) |
| `quic/.../params/TransportParameters.java` | `619a1cdc…` | `cedda91d…` | RESET_STREAM_AT (#116 F5) |
| `quic/src/test/.../ResetStreamAtNegotiationTest.java` | absent | `f6773992…` | RESET_STREAM_AT (#116 F5); reliable stream reset delivery (#116 F6) |
| `quic/src/test/.../FrameTest.java` | `3cec267d…` | `91715c64…` | RESET_STREAM_AT (#116 F5) |
| `quic/src/test/.../ResetStreamAtFrameTest.java` | absent | `f6d87ce8…` | RESET_STREAM_AT (#116 F5) |
| `quic/src/test/.../ResetStreamAtParameterTest.java` | absent | `81ed47d0…` | RESET_STREAM_AT (#116 F5) |
| `quic/src/test/.../TestTickets.java` | absent | `90bd8b17…` | RESET_STREAM_AT (#116 F5) |
| `quic/.../quic/EndpointDriver.java` | `744e2fbb…` | `6f5e52ca…` | compatible version negotiation (#116 F1); FFM UDP ECN socket and QUIC ECN recovery (#257); RFC 9369 version_information defaults and 0-RTT connectEarly coalescing (#258); the receive loop goes on after an error |
| `quic/.../quic/QuicClient.java` | `5185846f…` | `79847aff…` | compatible version negotiation (#116 F1); RFC 9369 version_information defaults and 0-RTT connectEarly coalescing (#258) |
| `quic/.../connection/ClientConfig.java` | `7f0d08b3…` | `c126b3e8…` | compatible version negotiation (#116 F1); RFC 9369 version_information defaults and 0-RTT connectEarly coalescing (#258) |
| `quic/.../connection/Endpoint.java` | `15012012…` | `c2495ca0…` | compatible version negotiation (#116 F1); server compatible version negotiation (#116 F2); tickets and tokens per QUIC version (#116 F2 review); FFM UDP ECN socket and QUIC ECN recovery (#257); RFC 9369 version_information defaults and 0-RTT connectEarly coalescing (#258) |
| `quic/src/test/.../AioquicInteropTest.java` | `73bae20d…` | `0522d6cd…` | compatible version negotiation (#116 F1); server compatible version negotiation (#116 F2); QUIC v2 key update label; RESET_STREAM_AT with aioquic; aioquic peers share the key-update gate, and the client reports the updates it started |
| `quic/src/test/.../VersionNegotiationRestartLoopbackTest.java` | absent | `8fefe516…` | compatible version negotiation (#116 F1) |
| `quic/src/test/.../CompatibleVersionNegotiationTest.java` | absent | `9315c663…` | compatible version negotiation (#116 F1); close #116 MUST gaps and Handshake-PTO rebind deadlock; review fixes for #116 MUST gaps; RFC 9369 version_information defaults and 0-RTT connectEarly coalescing (#258) |
| `quic/src/test/resources/interop/echo_server.py` | `03471def…` | `44a3f853…` | compatible version negotiation (#116 F1); aioquic peers share the key-update gate, and the client reports the updates it started |
| `quic/.../connection/SessionCache.java` | `621e31e1…` | `56230e38…` | compatible version negotiation (#116 F1) |
| `quic/.../connection/Chunks.java` | `ec805e35…` | `f0b92ca8…` | reliable stream reset delivery (#116 F6) |
| `quic/.../connection/Recovery.java` | `ac28058f…` | `da6a0a07…` | reliable stream reset delivery (#116 F6); FFM UDP ECN socket and QUIC ECN recovery (#257); local limit of the idle timeout |
| `quic/.../connection/RecvState.java` | `a75e89e0…` | `40b94f69…` | reliable stream reset delivery (#116 F6) |
| `quic/.../connection/Retransmits.java` | `089c2505…` | `a717525a…` | reliable stream reset delivery (#116 F6) |
| `quic/.../connection/Send.java` | `19b766cc…` | `85a9f899…` | reliable stream reset delivery (#116 F6); close #116 MUST gaps and Handshake-PTO rebind deadlock; review fixes for #116 MUST gaps |
| `quic/.../connection/SendBuffer.java` | `2eacb1bb…` | `1c907488…` | reliable stream reset delivery (#116 F6) |
| `quic/.../connection/SendState.java` | `adf05284…` | `683e1fc1…` | reliable stream reset delivery (#116 F6) |
| `quic/src/test/.../PartialResetLoopbackTest.java` | absent | `41d9e047…` | reliable stream reset delivery (#116 F6); reset review fix (#116 F6); a reset or STOP_SENDING wakes the stream's blocked writer or reader |
| `quic/src/test/.../Pair.java` | `530179f1…` | `79973343…` | reliable stream reset delivery (#116 F6); FFM UDP ECN socket and QUIC ECN recovery (#257); key update tests run from a seed |
| `quic/src/test/.../PartialResetTest.java` | absent | `1925c54e…` | reliable stream reset delivery (#116 F6); close #116 MUST gaps and Handshake-PTO rebind deadlock |
| `quic/.../connection/EndpointConfig.java` | `aa356cd3…` | `ff1284bd…` | server compatible version negotiation (#116 F2); tickets and tokens per QUIC version (#116 F2 review); FFM UDP ECN socket and QUIC ECN recovery (#257) |
| `quic/.../connection/ServerConfig.java` | `1b5b3af4…` | `b0c87711…` | server compatible version negotiation (#116 F2); tickets and tokens per QUIC version (#116 F2 review); RFC 9369 version_information defaults and 0-RTT connectEarly coalescing (#258) |
| `quic/.../quic/tls/ServerHandshake.java` | `1b9a82fd…` | `4de40abc…` | server compatible version negotiation (#116 F2); tickets and tokens per QUIC version (#116 F2 review) |
| `quic/.../quic/tls/TlsSession.java` | `87c26a36…` | `5d00fac1…` | server compatible version negotiation (#116 F2); tickets and tokens per QUIC version (#116 F2 review); QUIC v2 key update label |
| `quic/src/test/.../VersionNegotiationLoopbackTest.java` | absent | `822e47c9…` | server compatible version negotiation (#116 F2) |
| `quic/src/test/.../ServerVersionNegotiationTest.java` | absent | `134d48aa…` | server compatible version negotiation (#116 F2); tickets and tokens per QUIC version (#116 F2 review); RFC 9369 version_information defaults and 0-RTT connectEarly coalescing (#258) |
| `quic/src/test/resources/interop/echo_client.py` | `40482410…` | `a218645e…` | server compatible version negotiation (#116 F2); aioquic peer waits for each key update to be acknowledged; the peer counts a key update the server starts; aioquic peers share the key-update gate, and the client reports the updates it started |
| `quic/.../quic/tls/ServerTicket.java` | `0e3dceaa…` | `703ee73b…` | tickets and tokens per QUIC version (#116 F2 review) |
| `quic/.../quic/token/Token.java` | `b1d6c45c…` | `ab6b8bde…` | tickets and tokens per QUIC version (#116 F2 review) |
| `quic/.../quic/token/TokenPayload.java` | `412a218b…` | `295a5fba…` | tickets and tokens per QUIC version (#116 F2 review) |
| `quic/.../quic/token/TokenValidator.java` | `440018cb…` | `27ecfa70…` | tickets and tokens per QUIC version (#116 F2 review) |
| `quic/src/test/.../TokenTest.java` | `24385c79…` | `e7c6f3cb…` | tickets and tokens per QUIC version (#116 F2 review) |
| `quic/src/test/.../ConnectionTest.java` | `cc6f4632…` | `22e46634…` | close #116 MUST gaps and Handshake-PTO rebind deadlock; review fixes for #116 MUST gaps; QUIC v2 key update label; client Handshake PTO: the Finished in both datagrams; RESET_STREAM decoded across a key update in the STOP_SENDING test; key update tests run from a seed |
| `quic/src/test/.../StreamLifecycleTest.java` | `2d422efc…` | `108f1271…` | close #116 MUST gaps and Handshake-PTO rebind deadlock; review fixes for #116 MUST gaps |
| `quic/.../quic/ConnectionDriver.java` | `28e9633d…` | `991456eb…` | FFM UDP ECN socket and QUIC ECN recovery (#257); RFC 9369 version_information defaults and 0-RTT connectEarly coalescing (#258); a send window that grows with the congestion window |
| `quic/.../quic/EcnDatagramSocket.java` | absent | `135c5da6…` | FFM UDP ECN socket and QUIC ECN recovery (#257) |
| `quic/.../connection/PathData.java` | `9433897d…` | `70049566…` | FFM UDP ECN socket and QUIC ECN recovery (#257) |
| `quic/.../connection/SentPacket.java` | `c165a731…` | `416c5040…` | FFM UDP ECN socket and QUIC ECN recovery (#257) |
| `quic/.../connection/Transmit.java` | `2ad1d3c2…` | `b67de65b…` | FFM UDP ECN socket and QUIC ECN recovery (#257) |
| `quic/src/test/.../EcnLoopbackTest.java` | absent | `11c4069d…` | FFM UDP ECN socket and QUIC ECN recovery (#257) |
| `quic/src/test/.../EcnTest.java` | absent | `2d1e056a…` | FFM UDP ECN socket and QUIC ECN recovery (#257); key update tests run from a seed |
| `quic/.../connection/PathResponses.java` | `356ff948…` | `8e83f58c…` | RFC 9369 version_information defaults and 0-RTT connectEarly coalescing (#258) |
| `quic/src/test/.../ZeroRttLoopbackTest.java` | `b10a456c…` | `dafb49e0…` | RFC 9369 version_information defaults and 0-RTT connectEarly coalescing (#258) |
| `formal/crypto/bundle_checks.py` | `d40c5fe6…` | `738f0865…` | quic bundles the Dafny runtime, relocated |
| `scripts/security/crypto_current_release.py` | `08be8a24…` | `5c6c5346…` | quic bundles the Dafny runtime, relocated |
| `formal/crypto/adoption/HkdfHandshakeBenchmark.java` | `e030f413…` | `0329f330…` | quic bundles the Dafny runtime, relocated |
| `formal/nonce/BundleNonceSmoke.java` | `fa7d2966…` | `8bf3af0e…` | quic bundles the Dafny runtime, relocated |
| `quic/src/test/.../ChromeQuicClientTest.java` | `925abded…` | `69d5a274…` | chaos protection minimums |
| `quic/src/test/.../connection/ChaosProtectorTest.java` | absent | `51a89b88…` | chaos protection minimums |
| `quic/src/main/.../tls/KeySchedule.java` | `7de4512c…` | `d3dc4f73…` | QUIC v2 key update label |
| `quic/src/test/.../tls/HandshakeMatrixTest.java` | `ff52866a…` | `f39219f6…` | QUIC v2 key update label |
| `quic/src/test/.../tls/HandshakeTest.java` | `5bfd9d03…` | `2f3d91f1…` | QUIC v2 key update label |
| `quic/src/test/.../tls/Rfc8448Test.java` | `75a8d0f7…` | `07ae821c…` | QUIC v2 key update label |
| `quic/src/test/resources/interop/reset_at_peer.py` | absent | `bb298455…` | RESET_STREAM_AT with aioquic |
| `quic/src/test/.../connection/ZeroRttTest.java` | `2642b691…` | `1c63b76f…` | client Handshake PTO: the Finished in both datagrams |
| `quic/src/test/.../connection/HandshakeRebindTest.java` | absent | `6dea2a4b…` | server follows a client that rebinds in the handshake |
| `quic/src/test/.../connection/IdleLimitTest.java` | absent | `09742359…` | local limit of the idle timeout |
| `quic/src/test/resources/interop/key_updates.py` | absent | `dec7d1f7…` | aioquic peers share the key-update gate, and the client reports the updates it started |
| `quic/.../quic/tls/FingerprintSslSocket.java` | `15b68c6c…` | `098fd0d1…` | a browser profile's TLS holds locks, not monitors, while it waits for the server |
| `quic/.../quic/tls/TlsClientConnection.java` | `03c3add7…` | `58a568dc…` | a browser profile's TLS holds locks, not monitors, while it waits for the server |
| `quic/src/test/.../FingerprintSslContextTest.java` | `e81ba0f4…` | `c1584b4b…` | a browser profile's TLS holds locks, not monitors, while it waits for the server |
| `quic/src/test/.../tls/EchInteropTest.java` | `87f261bc…` | `9b382d7b…` | the ECH test stops its Go server in every case |
| `quic/src/test/resources/ech-server/main.go` | `d5989891…` | `4f2661c4…` | the ECH test stops its Go server in every case |
| `quic/src/test/.../quic/ReceiveLoopTest.java` | absent | `98fa3515…` | the receive loop goes on after an error |
| `quic/src/test/.../quic/StreamLimitLoopbackTest.java` | absent | `4e13a2e6…` | opening a stream takes a timeout |
| `quic/.../connection/DatagramState.java` | `bb6904db…` | `e52fb890…` | a send window that grows with the congestion window |
| `quic/.../quic/SendWindowBudget.java` | absent | `ae759c82…` | a send window that grows with the congestion window |
| `quic/src/test/.../SendWindowGrowthTest.java` | absent | `736e2653…` | a send window that grows with the congestion window |
| `quic/src/test/.../quic/StreamCreditLoopbackTest.java` | absent | `42998ae8…` | reading the end of a stream wakes the connection; every freed stream lets the peer open another |

The NativeShake traces are ghost-only: `dafny-shake-source-traces` requires a fresh translation to
equal the committed `verifiedcrypto` Java byte for byte, so no delivered class changes.

`test_delta.py` covers the positive view and the rejections: unselected delta file, current or release
mismatch, a no-op path, deletion, unsafe paths, policy and delivery-base binding, unknown keys, a dirty
tracked tree, an existing output, and a non-isolated interpreter. It also checks that undeclared drift
survives into the view.

`test_readme_table.py` checks that every row of the table above agrees with `pre-release.json`: each row
matches one declared path with the same release and current SHA-256 prefixes, and every declared path has a row.
