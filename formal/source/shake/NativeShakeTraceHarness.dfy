include "../../crypto/NativeShake.dfy"

// Universal two-run source-observation harnesses over the actual executable
// NativeShake methods. The two runs share public configuration (rate), phase
// (squeezing), public position and all lengths/offsets; lane state, input and
// output contents are arbitrary and chosen independently. The traces must be
// equal. These are proofs over all such pairs, not samples.
module NativeShakeTraceHarness {
  import T = NativeTypes
  import X = NativeShake
  import S = SpongeSpec

  ghost predicate SamePublic(a: X.Sponge, b: X.Sponge)
    reads a, b
  { a.rate == b.rate && a.position == b.position && a.squeezing == b.squeezing }

  ghost predicate Separate(a: X.Sponge, b: X.Sponge)
    reads a, b
  { {a as object, a.lanes, a.scratch, a.parity} !! {b as object, b.lanes, b.scratch, b.parity, b.offsets, b.sources}
    && {b as object, b.lanes, b.scratch, b.parity} !! {a as object, a.lanes, a.scratch, a.parity, a.offsets, a.sources} }

  method CheckXof(rate: T.I, in1: array<bv8>, in2: array<bv8>, length: T.I)
    requires S.ValidRate(rate as int) && T.JavaLength(in1.Length) && in1.Length == in2.Length && 0 <= length
  {
    var o1, t1 := X.Xof(rate,in1,length);
    var o2, t2 := X.Xof(rate,in2,length);
    assert t1 == t2;
    assert t1 == X.XofTrace(rate,in1.Length,length as int);
  }

  method CheckConstruct(rate: T.I)
    requires S.ValidRate(rate as int)
  {
    var a := new X.Sponge(rate);
    var b := new X.Sponge(rate);
    assert a.constructTrace == b.constructTrace == X.ConstructTrace();
  }

  method CheckUpdate(a: X.Sponge, b: X.Sponge, in1: array<bv8>, in2: array<bv8>, offset: T.I, length: T.I)
    requires a.Valid() && b.Valid() && SamePublic(a,b) && Separate(a,b)
    requires T.JavaLength(in1.Length) && in1.Length == in2.Length
    modifies a, a.lanes, a.scratch, a.parity, b, b.lanes, b.scratch, b.parity
  {
    var s1, t1 := a.Update(in1,offset,length);
    var s2, t2 := b.Update(in2,offset,length);
    assert s1 == s2;
    assert t1 == t2;
  }

  method CheckAbsorbOne(a: X.Sponge, b: X.Sponge, v1: bv8, v2: bv8)
    requires a.Valid() && b.Valid() && SamePublic(a,b) && Separate(a,b) && !a.squeezing
    modifies a, a.lanes, a.scratch, a.parity, b, b.lanes, b.scratch, b.parity
  {
    var t1 := a.AbsorbOne(v1);
    var t2 := b.AbsorbOne(v2);
    assert t1 == t2;
  }

  method CheckStart(a: X.Sponge, b: X.Sponge)
    requires a.Valid() && b.Valid() && SamePublic(a,b) && Separate(a,b)
    modifies a, a.lanes, a.scratch, a.parity, b, b.lanes, b.scratch, b.parity
  {
    var t1 := a.Start();
    var t2 := b.Start();
    assert t1 == t2;
  }

  method CheckNext(a: X.Sponge, b: X.Sponge)
    requires a.Valid() && b.Valid() && SamePublic(a,b) && Separate(a,b) && a.squeezing
    modifies a, a.lanes, a.scratch, a.parity, b, b.lanes, b.scratch, b.parity
  {
    var v1, t1 := a.Next();
    var v2, t2 := b.Next();
    assert t1 == t2;
  }

  method CheckRead(a: X.Sponge, b: X.Sponge, o1: array<bv8>, o2: array<bv8>)
    requires a.Valid() && b.Valid() && SamePublic(a,b) && Separate(a,b)
    requires T.JavaLength(o1.Length) && o1.Length == o2.Length && o1 != o2
    requires (o1 as object) != (a.sources as object) && (o1 as object) != (a.offsets as object)
    requires (o2 as object) != (b.sources as object) && (o2 as object) != (b.offsets as object)
    requires (o1 as object) != (b.sources as object) && (o1 as object) != (b.offsets as object)
    modifies a, a.lanes, a.scratch, a.parity, b, b.lanes, b.scratch, b.parity, o1, o2
  {
    var t1 := a.Read(o1);
    var t2 := b.Read(o2);
    assert t1 == t2;
  }

  method CheckDestroy(a: X.Sponge, b: X.Sponge)
    requires a.Valid() && b.Valid() && Separate(a,b)
    modifies a, a.lanes, a.scratch, a.parity, b, b.lanes, b.scratch, b.parity
  {
    var t1 := a.Destroy();
    var t2 := b.Destroy();
    assert t1 == t2;
  }

  method CheckPermute(a: X.Sponge, b: X.Sponge)
    requires a.Valid() && b.Valid() && Separate(a,b)
    modifies a.lanes, a.scratch, a.parity, b.lanes, b.scratch, b.parity
  {
    var t1 := a.Permute();
    var t2 := b.Permute();
    assert t1 == t2;
  }

  method CheckXorByte(a: X.Sponge, b: X.Sponge, at: T.I, v1: bv8, v2: bv8)
    requires a.lanes.Length == 25 && b.lanes.Length == 25 && a.lanes != b.lanes && 0 <= at < 200
    modifies a.lanes, b.lanes
  {
    var t1 := a.XorByte(at,v1);
    var t2 := b.XorByte(at,v2);
    assert t1 == t2;
  }
}
