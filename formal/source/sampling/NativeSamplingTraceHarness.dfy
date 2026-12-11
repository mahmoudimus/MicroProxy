include "../../crypto/NativeSampling.dfy"
include "../../crypto/NativeJdkHash.dfy"

// Universal two-run source-observation harnesses over the actual executable
// NativeSampling methods and the NativeJdkHash provider bindings. In every check
// the two runs share only PUBLIC values (lengths) and the explicitly RELEASED
// values below; array contents are otherwise arbitrary and chosen independently.
// The traces must be equal; these are proofs over all such pairs, not samples.
//
// Declassification, stated as a precondition rather than hidden:
//   IsPrefix  equal N.FirstInvalid(coefficients) and FirstNegative(coefficients)
//   Feed      the same for `current`, plus equal AcceptPattern(bytes)
//   Cbd2      nothing: arbitrary 128-byte inputs give one trace
//   Hash/Expand  nothing beyond the input length (trust boundary: the provider
//             trace is an extern axiom, see NativeJdkHash.dfy)
// The IsPrefix result is released too and asserted equal. The Feed result
// variant is not asserted here: the trace records it (Branch(2,..), Branch(4,..),
// Branch(24,used == 256)), so it is a function of the released values.
//
// Each Check method has exactly one assertion that a content-dependent trace can
// break: `assert t1 == t2`. replay.py requires a secrecy control to fail at the
// `assert t1 == t2` of its Check method and nowhere else.
module NativeSamplingTraceHarness {
  import T = NativeTypes
  import N = NativeCodec
  import X = NativeSampling
  import H = NativeJdkHash

  // Released: the first invalid index and whether that coefficient is negative.
  method CheckIsPrefix(a1: array<T.I>, a2: array<T.I>)
    requires T.JavaLength(a1.Length) && a1.Length == a2.Length
    requires N.FirstInvalid(T.Ints(a1)) == N.FirstInvalid(T.Ints(a2))
    requires X.FirstNegative(T.Ints(a1)) == X.FirstNegative(T.Ints(a2))
  {
    var ok1, t1 := X.IsPrefix(a1);
    var ok2, t2 := X.IsPrefix(a2);
    assert t1 == t2;
    assert ok1 == ok2;
  }

  // Noise sampling from secret bytes: nothing is released.
  method CheckCbd2(b1: array<bv8>, b2: array<bv8>)
    requires b1.Length == 128 && b2.Length == 128
  {
    var f1, t1 := X.Cbd2(b1);
    var f2, t2 := X.Cbd2(b2);
    assert t1 == t2;
  }

  // Released: the prefix values of `current` and the per-candidate acceptance pattern.
  method CheckFeed(c1: array<T.I>, c2: array<T.I>, b1: array<bv8>, b2: array<bv8>)
    requires T.JavaLength(c1.Length) && c1.Length == c2.Length
    requires T.JavaLength(b1.Length) && b1.Length == b2.Length
    requires N.FirstInvalid(T.Ints(c1)) == N.FirstInvalid(T.Ints(c2))
    requires X.FirstNegative(T.Ints(c1)) == X.FirstNegative(T.Ints(c2))
    requires X.AcceptPattern(T.Bytes(b1)) == X.AcceptPattern(T.Bytes(b2))
  {
    var r1, t1 := X.Feed(c1,b1);
    var r2, t2 := X.Feed(c2,b2);
    assert t1 == t2;
  }

  // The NativeMlKem.SamplePrefix call shape: an empty prefix and an 840-byte
  // SHAKE128 block; only the acceptance pattern is released.
  method CheckFeedSampler(c1: array<T.I>, c2: array<T.I>, b1: array<bv8>, b2: array<bv8>)
    requires c1.Length == 0 && c2.Length == 0 && b1.Length == 840 && b2.Length == 840
    requires X.AcceptPattern(T.Bytes(b1)) == X.AcceptPattern(T.Bytes(b2))
  {
    assert T.Ints(c1) == [] && T.Ints(c2) == [];
    var r1, t1 := X.Feed(c1,b1);
    var r2, t2 := X.Feed(c2,b2);
    assert t1 == t2;
  }

  // Provider bindings: only the input length is observed.
  method CheckHash(i1: array<bv8>, i2: array<bv8>)
    requires i1.Length == i2.Length
  {
    var o1, t1 := H.Hash(i1);
    var o2, t2 := H.Hash(i2);
    assert t1 == t2;
  }

  method CheckExpand(i1: array<bv8>, i2: array<bv8>)
    requires i1.Length == i2.Length
  {
    var o1, t1 := H.Expand(i1);
    var o2, t2 := H.Expand(i2);
    assert t1 == t2;
  }
}
