include "NativeTypes.dfy"
include "JdkHash.dfy"
include "../source/SourceTrace.dfy"

// Two native ABI bindings for the same two JDK provider primitives used by
// JdkHash. Equality to H/G, byte preservation, allocation, digest length and
// normal completion are explicit trust assumptions. No owned algorithm is
// assumed here. Provider/JVM correctness and physical erasure are external.
//
// Source observations (ghost only; the delivered Java is unchanged). Each call
// is observed as exactly one ProviderCall(site, provider, operation, hashLen,
// keyLen, inputLen, outputLen) event of public metadata: provider 1700 (the
// JdkHash namespace; a caller records Call(site, 1700 + id, 1) first), operation
// = local id (Hash/SHA3-256 1, Expand/SHA3-512 2), the digest length, no key, the
// input length and the output length. Input and digest bytes never appear.
// TRUST BOUNDARY: the methods are extern {:axiom}s, so `trace == ...Trace(..)`
// is assumed, not proved. It states which public values a call reveals at the
// source level; the JDK MessageDigest implementation's own timing and memory
// behaviour are outside the claim.
module NativeJdkHash {
  import T = NativeTypes
  import H = JdkHash
  import O = SourceObservationVocabulary
  // Opaque: callers carry the axiom without unfolding the canonical encoder.
  opaque ghost function HashTrace(length: int): seq<int>
  { O.Encode(O.ProviderCall(1,1700,1,32,0,length,32)) }
  opaque ghost function ExpandTrace(length: int): seq<int>
  { O.Encode(O.ProviderCall(1,1700,2,64,0,length,64)) }
  method {:extern "io.github.mahmoudimus.verifiedcrypto.native_kem_hash", "sha3_256"} {:axiom}
    Hash(input: array<bv8>) returns(output: array<bv8>, ghost trace: seq<int>)
    ensures fresh(output) && output.Length == 32
    ensures output[..] == H.H(input[..])
    ensures input[..] == old(input[..])
    ensures trace == HashTrace(input.Length)
  method {:extern "io.github.mahmoudimus.verifiedcrypto.native_kem_hash", "sha3_512"} {:axiom}
    Expand(input: array<bv8>) returns(output: array<bv8>, ghost trace: seq<int>)
    ensures fresh(output) && output.Length == 64
    ensures output[..] == H.G(input[..])
    ensures input[..] == old(input[..])
    ensures trace == ExpandTrace(input.Length)
}
