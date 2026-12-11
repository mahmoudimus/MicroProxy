include "../../crypto/NativeCodec.dfy"

// Universal two-run source-observation harnesses over the actual executable
// NativeCodec methods. In every check the two runs share only PUBLIC values:
// widths, lengths, shifts, bit counts and, for the declassified methods, the
// released first-invalid index. Coefficient and byte contents are arbitrary and
// chosen independently. The traces must be equal; these are proofs over all
// such pairs, not samples.
//
// Declassification, stated as a precondition rather than hidden:
//   IsCanonical      requires equal FirstInvalid(coefficients)
//   Decode           requires equal DecodeFirstInvalid(bytes, d); for d != 12 no
//   DecodeAndDecompress  such requirement exists (CheckDecodeNonModulus,
//                    CheckExpandNonModulus): the index is 256 there.
// The result variant (InvalidWidth/InvalidLength/ModulusError/Decoded) is also
// released; it is asserted to be equal in the two runs, being a function of
// d, the length and the released index.
//
// Each Check method has exactly one assertion that a content-dependent trace can break: `assert t1 == t2`.
// The remaining assertions compare released, public results (variants, ok flags); replay.py requires a
// secrecy control to fail at the `assert t1 == t2` of its Check method and nowhere else.
//
// Wipe and the nineteen pure helpers (Extract, Shift, PublicDiv, PublicMod, Pow2,
// GroupValue, EncodedByte, DecodedWord, ...) are untraced: they keep their
// value-only signatures. A caller records the call marker and the helper's public
// trace function applied to PUBLIC arguments only (WipeTrace(length),
// GroupValueTrace(d,g), ...); the coverage checker derives that trace function
// from the helper's own body, requires every trace-function parameter to be one of the helper's
// declared public formals (CMC015) and binds call sites by those names.
// Their traces are therefore exercised through the traced methods above, in
// which every call to a helper is part of the proved trace equality.
module NativeCodecTraceHarness {
  import T = NativeTypes
  import X = NativeCodec
  import S = CodecSpec

  // ---------- traced methods ----------

  method CheckCompress(x1: T.I, x2: T.I, d: T.I)
    requires 0 <= x1 < 3329 && 0 <= x2 < 3329 && 1 <= d <= 11
  {
    var r1, t1 := X.Compress(x1,d);
    var r2, t2 := X.Compress(x2,d);
    assert t1 == t2;
  }

  method CheckDecompress(y1: T.I, y2: T.I, d: T.I)
    requires 1 <= d <= 11 && 0 <= y1 as int < S.Pow2(d as int) && 0 <= y2 as int < S.Pow2(d as int)
  {
    var r1, t1 := X.Decompress(y1,d);
    var r2, t2 := X.Decompress(y2,d);
    assert t1 == t2;
  }

  method CheckEncode(f1: array<T.I>, f2: array<T.I>, d: T.I)
    requires S.Words(T.Ints(f1),d as int) && S.Words(T.Ints(f2),d as int)
  {
    var b1, t1 := X.Encode(f1,d);
    var b2, t2 := X.Encode(f2,d);
    assert t1 == t2;
  }

  // Released: the index of the first coefficient outside [0,3329).
  method CheckIsCanonical(a1: array<T.I>, a2: array<T.I>)
    requires a1.Length == 256 && a2.Length == 256
    requires forall j: int :: 0 <= j < 256 ==> 0 <= a1[j] && 0 <= a2[j]
    requires X.FirstInvalid(T.Ints(a1)) == X.FirstInvalid(T.Ints(a2))
  {
    var ok1, t1 := X.IsCanonical(a1);
    var ok2, t2 := X.IsCanonical(a2);
    assert t1 == t2;
    assert ok1 == ok2;
  }

  // Released: the variant and, for d == 12, the first invalid word index.
  method CheckDecode(b1: array<bv8>, b2: array<bv8>, d: T.I)
    requires T.JavaLength(b1.Length) && b1.Length == b2.Length
    requires X.DecodeFirstInvalid(T.Bytes(b1),d as int) == X.DecodeFirstInvalid(T.Bytes(b2),d as int)
  {
    var r1, t1 := X.Decode(b1,d);
    var r2, t2 := X.Decode(b2,d);
    assert t1 == t2;
    assert r1.InvalidWidth? == r2.InvalidWidth? && r1.InvalidLength? == r2.InvalidLength? &&
           r1.ModulusError? == r2.ModulusError? && r1.Decoded? == r2.Decoded?;
  }

  // d != 12: nothing beyond the variant is released, so no equal-index assumption.
  method CheckDecodeNonModulus(b1: array<bv8>, b2: array<bv8>, d: T.I)
    requires T.JavaLength(b1.Length) && b1.Length == b2.Length && d != 12
  {
    X.DecodeFirstInvalidNonModulus(T.Bytes(b1),d as int);
    X.DecodeFirstInvalidNonModulus(T.Bytes(b2),d as int);
    var r1, t1 := X.Decode(b1,d);
    var r2, t2 := X.Decode(b2,d);
    assert t1 == t2;
  }

  method CheckCompressAndEncode(f1: array<T.I>, f2: array<T.I>, d: T.I)
    requires T.Canonical(f1) && T.Canonical(f2) && X.Width(d)
  {
    var b1, t1 := X.CompressAndEncode(f1,d);
    var b2, t2 := X.CompressAndEncode(f2,d);
    assert t1 == t2;
  }

  method CheckDecodeAndDecompress(b1: array<bv8>, b2: array<bv8>, d: T.I)
    requires T.JavaLength(b1.Length) && b1.Length == b2.Length
    requires X.DecodeFirstInvalid(T.Bytes(b1),d as int) == X.DecodeFirstInvalid(T.Bytes(b2),d as int)
  {
    var r1, t1 := X.DecodeAndDecompress(b1,d);
    var r2, t2 := X.DecodeAndDecompress(b2,d);
    assert t1 == t2;
    assert r1.Decoded? == r2.Decoded?;
  }

  method CheckExpandNonModulus(b1: array<bv8>, b2: array<bv8>, d: T.I)
    requires T.JavaLength(b1.Length) && b1.Length == b2.Length && d != 12
  {
    X.DecodeFirstInvalidNonModulus(T.Bytes(b1),d as int);
    X.DecodeFirstInvalidNonModulus(T.Bytes(b2),d as int);
    var r1, t1 := X.DecodeAndDecompress(b1,d);
    var r2, t2 := X.DecodeAndDecompress(b2,d);
    assert t1 == t2;
  }
}
