# keccak-006 pre-release delta

keccak-006 seals the released 0.10.0 tree (`b80932f3`, tree `8231287a`). Any change to a
sealed or pinned input fails `keccak-current-epoch` until the next release gets its own epoch.
This directory lets one reviewed, byte-pinned delta through without changing keccak-006 or its
selection.

`delta.py materialize` creates a detached worktree of `HEAD`. For every path in the delta file it
checks the current bytes and the 0.10.0 bytes against their pinned SHA-256 values, then writes the
0.10.0 bytes back (or removes a path the release does not have). Nothing else in the view changes,
so the unchanged keccak-006 `prepare`/`check` that runs on it still rejects any undeclared drift.
The workflow pins both `delta.py` and `hkdf-array.json` by SHA-256 literals.

## What this does and does not establish

- The view establishes that the checkout equals the keccak-006 subject everywhere except the
  declared paths.
- The declared paths' new bytes are established by the jobs the delta file names: the
  `dafny-hkdf-source-traces` proofs, controls and generated-Java checks, and the `ci.yml` test job.
- No released artifact contains the new bytes yet, so there is no whole-artifact qualification of
  them. The next release epoch seals them and this delta is deleted.

## Current delta: `hkdf-array.json`

| Path | 0.10.0 | Current |
| --- | --- | --- |
| `formal/dafny/hkdf/Hkdf.dfy` | `caea4393…` | `4ff0be35…` |
| `quic/.../verifiedhkdf/HkdfBridge.java` | `ddd8d59f…` | `1c2af742…` |
| `quic/.../verifiedhkdf/VerifiedHkdf/__default.java` | `e0301697…` | `4d44ac80…` |
| `quic/src/test/.../HkdfArrayInputTest.java` | absent | `36da9075…` |
| `quic/.../EndpointDriver.java` | `744e2fbb…` | `f8be7624…` |
| `quic/.../QuicClient.java` | `5185846f…` | `e87a4d2a…` |
| `quic/.../connection/ClientConfig.java` | `7f0d08b3…` | `f626aa4d…` |
| `quic/.../connection/Connection.java` | `4e25d6b8…` | `2a20b36d…` |
| `quic/.../connection/Endpoint.java` | `15012012…` | `00e8b845…` |
| `quic/src/test/.../AioquicInteropTest.java` | `73bae20d…` | `e355865b…` |
| `quic/src/test/.../VersionNegotiationRestartLoopbackTest.java` | absent | `8fefe516…` |
| `quic/src/test/.../connection/CompatibleVersionNegotiationTest.java` | absent | `2d613cdf…` |
| `quic/src/test/resources/interop/echo_server.py` | `03471def…` | `d3cfcb6f…` |
| `quic/.../connection/SessionCache.java` | `621e31e1…` | `56230e38…` |

`test_delta.py` covers the positive view and the rejections: unselected delta file, current or release
mismatch, a no-op path, deletion, unsafe paths, policy and delivery-base binding, unknown keys, a dirty
tracked tree, an existing output, and a non-isolated interpreter. It also checks that undeclared drift
survives into the view.
