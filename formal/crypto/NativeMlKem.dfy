include "KemSpec.dfy"
include "NativeJdkHash.dfy"
include "NativeSampling.dfy"
include "NativeShake.dfy"
include "NativePolynomial.dfy"
include "../source/SourceTrace.dfy"

// Composition formulas adapted from Go crypto/internal/fips140/mlkem via
// MlKem768.java (Copyright 2023 The Go Authors, BSD-3-Clause). Native ownership,
// byte/int refinement, failure cleanup and Dafny proofs are new work.
//
// Source observations (ghost only; the delivered Java is unchanged).
//
// Every executable method returns a ghost `trace: seq<int>` of SourceTrace
// events and proves it equal to a ghost trace function of PUBLIC values only:
// array lengths, loop indices, the Boolean mode flags (transposed, inverse,
// ntt), widths, and the released values named below. Key, message, noise,
// coefficient and byte contents never appear in a trace. The two class
// constructors cannot have outputs; a caller records Call(site,id,arity)
// followed by PublicKeyInitTrace()/SecretKeyInitTrace(), which the coverage
// checker derives from the constructor body (field assignments only).
//
// Local call targets (MlKem = 1400 + id when called from another module):
//   WipeBytes 1, WipeInts 2, WipePolys 3, Slice 4, Join 5, Tag 6, Select 7,
//   CopyInto 8, Noise 9, SamplePrefix 10, Sample 11, ExpandMatrix 12,
//   Expand 13, EncodeVector 14, NoiseVector 15, Row 16, CopyInts 17,
//   DotStep 18, Dot 19, RowProduct 20, MatrixProduct 21, KeyMaterial 22,
//   EncodePublic 23, AssembleKey 24, BuildKey 25, KeyGen 26, DecodeKeyPart 27,
//   ParseWords 28, Parse 29, EncryptU 30, EncryptV 31, Encrypt 32,
//   CipherPart 33, DecodeCipherU 34, DecryptMask 35, Decrypt 36, Encaps 37,
//   WipeBytePreservingKey 38, WipeDecapsBuffers 39, Decaps 40,
//   DecapsAndDestroy 41, DecapsFromSeed 42, SerializeSecret 43,
//   PublicKey constructor 44, PublicKey.Destroy 45, SecretKey constructor 46,
//   SecretKey.Destroy 47.
// Calls into other modules use their namespace and the callee's own trace:
// Shake 1100 + id (Xof 1112: NativeShake gives Xof no local id; 12 is the next
// free one), Sampling 1200 + id (Cbd2 1202, Feed 1203), Codec 1300 + id (Decode 1325, CompressAndEncode 1326,
// DecodeAndDecompress 1327), Polynomial 1600 + id (Ntt 1617, InverseNtt 1618,
// NttMul 1620; Add 1622 and Sub 1623: NativePolynomial assigns them no local
// id, 22 and 23 are the next free ones), JdkHash 1700 + id (Hash 1701,
// Expand 1702; their traces are NativeJdkHash's {:axiom} provider traces).
//
// Evaluation order: operands before operator, left to right; adjacent Ops of
// one statement coalesce; for `a[e] := rhs` the index operations precede the
// right-hand side (the generated Java computes the index first). Sites are
// numbered 1.. in source order per method; a for loop takes three sites
// (start bound, end bound, check), a while loop records Branch(site, guard)
// at every evaluation of its guard. An allocation (including an initializer
// `i => v` that ignores its index) is one Alloc(site,size) event. Reads of
// const object fields and datatype discriminators/destructors are not
// observations (no array element is accessed).
//
// DECLASSIFICATION (released information, not hidden):
//   * DecodeKeyPart / ParseWords / Parse / Encaps decode the PUBLIC
//     encapsulation key and stop at the first non-canonical coefficient
//     (NativeCodec.DecodeFirstInvalid of each 384-byte part, KeyRelease).
//   * ExpandMatrix (and through it KeyGen, Parse, Encaps, DecapsFromSeed)
//     expands the matrix from the seed rho; its rejection-sampling schedule
//     is released: per entry the number of kept coefficients (MatrixRelease)
//     and NativeSampling.Feed's own released acceptance pattern
//     (MatrixPatterns). Both are functions of rho only. In Parse and Encaps
//     rho is read from the public encapsulation key. In KeyGen (and so in
//     DecapsFromSeed) rho = G(d || 3)[..32]: a successful KeyGen publishes it
//     in the encapsulation key, but on the RejectionLimit path (some entry f
//     keeps fewer than 256 coefficients from its 840 XOF bytes) KeyGen
//     publishes no key, and its trace still releases the kept counts and
//     Feed patterns of entries 0..f of that UNPUBLISHED rho.
//   * Noise sampling from sigma/coins, decryption, re-encryption and the
//     implicit-rejection selection in Decaps release nothing: their traces
//     are constants of the public lengths. In particular the Decaps match bit
//     (ciphertext == re-encryption) is hidden: Select is branch-free.
module NativeMlKem {
  import T = NativeTypes
  import S = KemSpec
  import P = PolySpec
  import C = CodecSpec
  import NC = NativeCodec
  import NS = NativeSampling
  import SX = SpongeSpec
  import X = NativeShake
  import H = NativeJdkHash
  import J = JdkHash
  import ST = SourceTrace
  import NP = NativePolynomial

  ghost function {:opaque} Polys(a: array<array<T.I>>): seq<seq<int>>
    reads a, set i: int | 0 <= i < a.Length :: a[i]
    ensures |Polys(a)| == a.Length
    ensures forall i | 0 <= i < a.Length :: Polys(a)[i] == T.Ints(a[i])
  { seq(a.Length,i requires 0 <= i < a.Length reads PolyObjects(a) => T.Ints(a[i])) }
  ghost function PolyObjects(a: array<array<T.I>>): set<object>
    reads a
  { {a} + set i: int | 0 <= i < a.Length :: a[i] as object }
  ghost predicate Vec(a: array<array<T.I>>, n: nat)
    reads PolyObjects(a)
    ensures Vec(a,n) == S.Vec(Polys(a),n)
  { VecEquation(a,n); a.Length == n && forall i | 0 <= i < n :: T.Canonical(a[i]) }
  lemma NativeCanonical(a: array<T.I>)
    ensures T.Canonical(a) == P.Canonical(T.Ints(a))
  {
    forall j | 0 <= j < a.Length
      ensures T.Ints(a)[j] == a[j] as int
    {}
  }
  lemma VecEquation(a: array<array<T.I>>, n: nat)
    ensures (a.Length == n && forall i | 0 <= i < n :: T.Canonical(a[i])) == S.Vec(Polys(a),n)
  {
    if a.Length == n {
      forall i | 0 <= i < n
        ensures T.Canonical(a[i]) == P.Canonical(Polys(a)[i])
      { NativeCanonical(a[i]); assert Polys(a)[i] == T.Ints(a[i]); }
    }
  }
  ghost predicate Distinct(a: array<array<T.I>>)
    reads a
  { forall i,j | 0 <= i < j < a.Length :: a[i] != a[j] }
  ghost predicate ZeroBytes(a: array<bv8>) reads a
  { forall i | 0 <= i < a.Length :: a[i] == 0 }
  ghost predicate ZeroInts(a: array<T.I>) reads a
  { forall i | 0 <= i < a.Length :: a[i] == 0 }

  class PublicKey {
    const matrix: array<array<T.I>>
    const t: array<array<T.I>>
    const rho: array<bv8>
    const encoded: array<bv8>
    const hash: array<bv8>
    var destroyed: bool

    ghost function Repr(): set<object>
      reads this,matrix,t
    { {this,rho,encoded,hash}+PolyObjects(matrix)+PolyObjects(t) }
    ghost function Model(): S.PublicKey
      reads Repr()
    { S.PublicKey(Polys(matrix),Polys(t),rho[..],encoded[..],hash[..]) }
    ghost predicate Valid()
      reads Repr()
    {
      !destroyed && S.ValidPublic(Model()) && Vec(matrix,9) && Vec(t,3) && Distinct(matrix) && Distinct(t) &&
      PolyObjects(matrix) !! PolyObjects(t) && rho != encoded && rho != hash && encoded != hash
    }
    constructor(a: array<array<T.I>>, words: array<array<T.I>>, seed: array<bv8>, bytes: array<bv8>, digest: array<bv8>)
      requires S.ValidPublic(S.PublicKey(Polys(a),Polys(words),seed[..],bytes[..],digest[..]))
      requires Distinct(a) && Distinct(words) && PolyObjects(a) !! PolyObjects(words)
      requires seed != bytes && seed != digest && bytes != digest
      ensures Valid()
      ensures Model() == old(S.PublicKey(Polys(a),Polys(words),seed[..],bytes[..],digest[..]))
      ensures matrix == a && t == words && rho == seed && encoded == bytes && hash == digest
      ensures Repr() == {this,seed,bytes,digest}+PolyObjects(a)+PolyObjects(words)
    {
      matrix := a; t := words; rho := seed; encoded := bytes; hash := digest; destroyed := false;
    }
    method Destroy() returns(ghost trace: seq<int>)
      requires Valid()
      modifies Repr()
      ensures destroyed
      ensures forall i | 0 <= i < matrix.Length :: ZeroInts(matrix[i])
      ensures forall i | 0 <= i < t.Length :: ZeroInts(t[i])
      ensures ZeroBytes(rho) && ZeroBytes(encoded) && ZeroBytes(hash)
      ensures trace == PublicKeyDestroyTrace()
    {
      VecShape(matrix,9); VecShape(t,3);
      PublicLengths(Model());
      var matrixWipe := WipePolys(matrix);
      trace := ST.Call(1,3,1) + matrixWipe;
      var tWipe := WipePolys(t);
      trace := trace + ST.Call(2,3,1) + tWipe;
      var rhoWipe := WipeBytes(rho);
      trace := trace + ST.Call(3,1,1) + rhoWipe;
      var encodedWipe := WipeBytes(encoded);
      trace := trace + ST.Call(4,1,1) + encodedWipe;
      var hashWipe := WipeBytes(hash);
      trace := trace + ST.Call(5,1,1) + hashWipe;
      destroyed := true;
      reveal PublicKeyDestroyTrace();
    }
  }
  class SecretKey {
    const seed: array<bv8>
    const s: array<array<T.I>>
    const ek: PublicKey
    var destroyed: bool
    ghost function Repr(): set<object>
      reads this,s,ek,ek.matrix,ek.t
    { {this,seed}+PolyObjects(s)+ek.Repr() }
    ghost function Model(): S.SecretKey
      reads Repr()
    { S.SecretKey(seed[..],Polys(s),ek.Model()) }
    ghost predicate Valid()
      reads Repr()
    { !destroyed && seed.Length == 64 && Vec(s,3) && Distinct(s) && ek.Valid() &&
      {seed} !! ek.Repr() && PolyObjects(s) !! ek.Repr() }
    constructor(bytes: array<bv8>, words: array<array<T.I>>, publicKey: PublicKey)
      requires bytes.Length == 64 && Vec(words,3) && Distinct(words) && publicKey.Valid()
      requires {bytes} !! publicKey.Repr() && PolyObjects(words) !! publicKey.Repr()
      ensures Valid() && S.ValidSecret(Model())
      ensures Model() == old(S.SecretKey(bytes[..],Polys(words),publicKey.Model()))
      ensures seed == bytes && s == words && ek == publicKey
      ensures Repr() == {this,bytes}+PolyObjects(words)+publicKey.Repr()
    { seed := bytes; s := words; ek := publicKey; destroyed := false; }
    method Destroy() returns(ghost trace: seq<int>)
      requires Valid()
      modifies Repr()
      ensures destroyed && ZeroBytes(seed) && ek.destroyed
      ensures ZeroBytes(ek.rho) && ZeroBytes(ek.encoded) && ZeroBytes(ek.hash)
      ensures forall i | 0 <= i < s.Length :: ZeroInts(s[i])
      ensures forall i | 0 <= i < ek.matrix.Length :: ZeroInts(ek.matrix[i])
      ensures forall i | 0 <= i < ek.t.Length :: ZeroInts(ek.t[i])
      ensures trace == SecretKeyDestroyTrace()
    {
      VecShape(s,3);
      var seedWipe := WipeBytes(seed);
      trace := ST.Call(1,1,1) + seedWipe;
      var sWipe := WipePolys(s);
      trace := trace + ST.Call(2,3,1) + sWipe;
      var ekTrace := ek.Destroy();
      trace := trace + ST.Call(3,45,0) + ekTrace;
      destroyed := true;
      reveal SecretKeyDestroyTrace();
    }
  }
  // A valid public key has the encapsulation-key byte lengths.
  lemma PublicLengths(ek: S.PublicKey)
    requires S.ValidPublic(ek)
    ensures |ek.rho| == 32 && |ek.encoded| == 1184 && |ek.hash| == 32
  {}
  opaque ghost function PublicKeyDestroyTrace(): seq<int>
  {
    ST.Call(1,3,1) + WipePolysTrace(Shape(9)) + ST.Call(2,3,1) + WipePolysTrace(Shape(3))
    + ST.Call(3,1,1) + WipeBytesTrace(32) + ST.Call(4,1,1) + WipeBytesTrace(1184) + ST.Call(5,1,1) + WipeBytesTrace(32)
  }
  opaque ghost function SecretKeyDestroyTrace(): seq<int>
  { ST.Call(1,1,1) + WipeBytesTrace(64) + ST.Call(2,3,1) + WipePolysTrace(Shape(3)) + ST.Call(3,45,0) + PublicKeyDestroyTrace() }

  // ---------- clearing (roles: the cleared array 0) ----------
  ghost function WipeStep(i: int): seq<int>
  { ST.LoopCheck(3,true,i) + ST.Write(4,0,i) }
  // The UpTo accumulators are opaque: callers instantiate them at literal sizes.
  opaque ghost function WipeUpTo(n: nat): seq<int>
  { if n == 0 then [] else WipeUpTo(n-1) + WipeStep(n-1) }
  lemma WipeUpToZero() ensures WipeUpTo(0) == [] { reveal WipeUpTo(); }
  lemma WipeUpToStep(n: nat) ensures WipeUpTo(n+1) == WipeUpTo(n) + WipeStep(n) { reveal WipeUpTo(); }
  opaque ghost function WipeBytesTrace(length: nat): seq<int>
  { ST.LoopBound(1,0) + ST.LoopBound(2,length) + WipeUpTo(length) + ST.LoopCheck(3,false,length) }
  opaque ghost function WipeIntsTrace(length: nat): seq<int>
  { ST.LoopBound(1,0) + ST.LoopBound(2,length) + WipeUpTo(length) + ST.LoopCheck(3,false,length) }

  // These postconditions establish source writes to every array element.
  // JVM/compiler/JIT retention, register copies, caches and provider internals
  // require a separate physical-erasure assumption and are not proved here.
  method WipeBytes(a: array<bv8>) returns(ghost trace: seq<int>)
    requires T.JavaLength(a.Length)
    modifies a
    ensures ZeroBytes(a)
    ensures trace == WipeBytesTrace(a.Length)
  {
    var n: T.I := a.Length as T.I;
    trace := ST.LoopBound(1,0) + ST.LoopBound(2,n as int);
    ghost var prefix := trace;
    WipeUpToZero();
    for i: T.I := 0 to n
      modifies a
      invariant forall j: int :: 0 <= j < i as int ==> a[j] == 0
      invariant trace == prefix + WipeUpTo(i as int)
    {
      WipeUpToStep(i as int);
      trace := trace + ST.LoopCheck(3,true,i as int) + ST.Write(4,0,i as int);
      a[i] := 0;
    }
    trace := trace + ST.LoopCheck(3,false,n as int);
    reveal WipeBytesTrace();
  }
  method WipeInts(a: array<T.I>) returns(ghost trace: seq<int>)
    requires T.JavaLength(a.Length)
    modifies a
    ensures ZeroInts(a)
    ensures trace == WipeIntsTrace(a.Length)
  {
    var n: T.I := a.Length as T.I;
    trace := ST.LoopBound(1,0) + ST.LoopBound(2,n as int);
    ghost var prefix := trace;
    WipeUpToZero();
    for i: T.I := 0 to n
      modifies a
      invariant forall j: int :: 0 <= j < i as int ==> a[j] == 0
      invariant trace == prefix + WipeUpTo(i as int)
    {
      WipeUpToStep(i as int);
      trace := trace + ST.LoopCheck(3,true,i as int) + ST.Write(4,0,i as int);
      a[i] := 0;
    }
    trace := trace + ST.LoopCheck(3,false,n as int);
    reveal WipeIntsTrace();
  }
  // The coefficient-array lengths of a vector/matrix: public shapes (sampled
  // entries have length 256, not yet sampled/decoded entries length 0).
  ghost function Lengths(a: array<array<T.I>>): seq<int>
    reads a
  { seq(a.Length,i requires 0 <= i < a.Length reads a => a[i].Length) }
  ghost function WipePolysStep(lengths: seq<int>, i: int): seq<int>
    requires 0 <= i < |lengths| && 0 <= lengths[i]
  { ST.LoopCheck(3,true,i) + ST.Read(4,0,i) + ST.Call(5,2,1) + WipeIntsTrace(lengths[i]) }
  opaque ghost function WipePolysUpTo(lengths: seq<int>, n: nat): seq<int>
    requires n <= |lengths| && forall j | 0 <= j < |lengths| :: 0 <= lengths[j]
  { if n == 0 then [] else WipePolysUpTo(lengths,n-1) + WipePolysStep(lengths,n-1) }
  lemma WipePolysUpToZero(lengths: seq<int>)
    requires forall j | 0 <= j < |lengths| :: 0 <= lengths[j]
    ensures WipePolysUpTo(lengths,0) == []
  { reveal WipePolysUpTo(); }
  lemma WipePolysUpToStep(lengths: seq<int>, n: nat)
    requires n < |lengths| && forall j | 0 <= j < |lengths| :: 0 <= lengths[j]
    ensures WipePolysUpTo(lengths,n+1) == WipePolysUpTo(lengths,n) + WipePolysStep(lengths,n)
  { reveal WipePolysUpTo(); }
  opaque ghost function WipePolysTrace(lengths: seq<int>): seq<int>
    requires forall j | 0 <= j < |lengths| :: 0 <= lengths[j]
  { ST.LoopBound(1,0) + ST.LoopBound(2,|lengths|) + WipePolysUpTo(lengths,|lengths|) + ST.LoopCheck(3,false,|lengths|) }
  // Literal shapes used by callers: three or nine coefficient arrays of 256.
  ghost function Shape(n: nat): seq<int> { seq(n,i => 256) }
  lemma ShapeOf(a: array<array<T.I>>, n: nat)
    requires a.Length == n && forall i | 0 <= i < n :: a[i].Length == 256
    ensures Lengths(a) == Shape(n)
  {}
  lemma VecShape(a: array<array<T.I>>, n: nat)
    requires Vec(a,n)
    ensures Lengths(a) == Shape(n)
  {}
  method WipePolys(a: array<array<T.I>>) returns(ghost trace: seq<int>)
    requires T.JavaLength(a.Length)
    requires forall i | 0 <= i < a.Length :: T.JavaLength(a[i].Length)
    modifies PolyObjects(a)
    ensures a[..] == old(a[..]) && Lengths(a) == old(Lengths(a))
    ensures forall i | 0 <= i < a.Length :: ZeroInts(a[i])
    ensures trace == WipePolysTrace(Lengths(a))
  {
    ghost var lengths := Lengths(a);
    var n: T.I := a.Length as T.I;
    trace := ST.LoopBound(1,0) + ST.LoopBound(2,n as int);
    ghost var prefix := trace;
    WipePolysUpToZero(lengths);
    for i: T.I := 0 to n
      modifies PolyObjects(a)
      invariant forall j: int :: 0 <= j < i as int ==> ZeroInts(a[j])
      invariant forall j: int :: 0 <= j < a.Length ==> T.JavaLength(a[j].Length)
      invariant a[..] == old(a[..])
      invariant Lengths(a) == lengths
      invariant trace == prefix + WipePolysUpTo(lengths,i as int)
    {
      WipePolysUpToStep(lengths,i as int);
      ghost var wipeTrace: seq<int>;
      trace := trace + ST.LoopCheck(3,true,i as int) + ST.Read(4,0,i as int) + ST.Call(5,2,1);
      wipeTrace := WipeInts(a[i]);
      trace := trace + wipeTrace;
    }
    trace := trace + ST.LoopCheck(3,false,n as int);
    reveal WipePolysTrace();
  }

  // ---------- byte copies ----------
  // Slice roles: source 0, fresh copy 1.
  ghost function SliceStep(start: int, i: int): seq<int>
  { ST.LoopCheck(4,true,i) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(5,0,start+i) + ST.Write(6,1,i) }
  opaque ghost function SliceUpTo(start: int, n: nat): seq<int>
  { if n == 0 then [] else SliceUpTo(start,n-1) + SliceStep(start,n-1) }
  lemma SliceUpToZero(start: int) ensures SliceUpTo(start,0) == [] { reveal SliceUpTo(); }
  lemma SliceUpToStep(start: int, n: nat) ensures SliceUpTo(start,n+1) == SliceUpTo(start,n) + SliceStep(start,n) { reveal SliceUpTo(); }
  opaque ghost function SliceTrace(start: int, length: nat): seq<int>
  { ST.Alloc(1,length) + ST.LoopBound(2,0) + ST.LoopBound(3,length) + SliceUpTo(start,length) + ST.LoopCheck(4,false,length) }
  method Slice(a: array<bv8>, start: T.I, length: T.I) returns(b: array<bv8>, ghost trace: seq<int>)
    requires T.JavaLength(a.Length)
    requires 0 <= start && 0 <= length && start as int + length as int <= a.Length
    ensures fresh(b) && b[..] == a[start as int..start as int+length as int]
    ensures b.Length == length as int
    ensures trace == SliceTrace(start as int,length as int)
  {
    b := new bv8[length];
    trace := ST.Alloc(1,length as int);
    trace := trace + ST.LoopBound(2,0) + ST.LoopBound(3,length as int);
    ghost var prefix := trace;
    SliceUpToZero(start as int);
    for i: T.I := 0 to length
      modifies b
      invariant forall j: int :: 0 <= j < i as int ==> b[j] == a[start as int+j]
      invariant trace == prefix + SliceUpTo(start as int,i as int)
    {
      SliceUpToStep(start as int,i as int);
      trace := trace + ST.LoopCheck(4,true,i as int) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(5,0,((start as T.L)+(i as T.L)) as int) + ST.Write(6,1,i as int);
      b[i] := a[(start as T.L)+(i as T.L)];
    }
    trace := trace + ST.LoopCheck(4,false,length as int);
    reveal SliceTrace();
  }
  // Join roles: first input 0, second input 1, result 2.
  ghost function JoinFirstStep(i: int): seq<int>
  { ST.LoopCheck(4,true,i) + ST.Read(5,0,i) + ST.Write(6,2,i) }
  opaque ghost function JoinFirstUpTo(n: nat): seq<int>
  { if n == 0 then [] else JoinFirstUpTo(n-1) + JoinFirstStep(n-1) }
  lemma JoinFirstUpToZero() ensures JoinFirstUpTo(0) == [] { reveal JoinFirstUpTo(); }
  lemma JoinFirstUpToStep(n: nat) ensures JoinFirstUpTo(n+1) == JoinFirstUpTo(n) + JoinFirstStep(n) { reveal JoinFirstUpTo(); }
  ghost function JoinSecondStep(offset: int, i: int): seq<int>
  { ST.LoopCheck(9,true,i) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(10,1,i) + ST.Write(11,2,offset+i) }
  opaque ghost function JoinSecondUpTo(offset: int, n: nat): seq<int>
  { if n == 0 then [] else JoinSecondUpTo(offset,n-1) + JoinSecondStep(offset,n-1) }
  lemma JoinSecondUpToZero(offset: int) ensures JoinSecondUpTo(offset,0) == [] { reveal JoinSecondUpTo(); }
  lemma JoinSecondUpToStep(offset: int, n: nat) ensures JoinSecondUpTo(offset,n+1) == JoinSecondUpTo(offset,n) + JoinSecondStep(offset,n) { reveal JoinSecondUpTo(); }
  opaque ghost function JoinTrace(first: nat, second: nat): seq<int>
  {
    ST.Ops(1,0,0,0,0,0,0) + ST.Alloc(1,first+second)
    + ST.LoopBound(2,0) + ST.LoopBound(3,first) + JoinFirstUpTo(first) + ST.LoopCheck(4,false,first)
    + ST.LoopBound(7,0) + ST.LoopBound(8,second) + JoinSecondUpTo(first,second) + ST.LoopCheck(9,false,second)
  }
  method Join(a: array<bv8>, b: array<bv8>) returns(c: array<bv8>, ghost trace: seq<int>)
    requires T.JavaLength(a.Length+b.Length)
    ensures fresh(c) && c[..] == a[..]+b[..]
    ensures c.Length == a.Length+b.Length
    ensures trace == JoinTrace(a.Length,b.Length)
  {
    var n: T.I := a.Length as T.I;
    var m: T.I := b.Length as T.I;
    c := new bv8[n+m];
    trace := ST.Ops(1,0,0,0,0,0,0) + ST.Alloc(1,(n+m) as int);
    trace := trace + ST.LoopBound(2,0) + ST.LoopBound(3,n as int);
    ghost var prefix := trace;
    JoinFirstUpToZero();
    for i: T.I := 0 to n
      modifies c
      invariant forall j: int :: 0 <= j < i as int ==> c[j] == a[j]
      invariant trace == prefix + JoinFirstUpTo(i as int)
    {
      JoinFirstUpToStep(i as int);
      trace := trace + ST.LoopCheck(4,true,i as int) + ST.Read(5,0,i as int) + ST.Write(6,2,i as int);
      c[i] := a[i];
    }
    trace := trace + ST.LoopCheck(4,false,n as int);
    trace := trace + ST.LoopBound(7,0) + ST.LoopBound(8,m as int);
    ghost var middle := trace;
    JoinSecondUpToZero(n as int);
    for i: T.I := 0 to m
      modifies c
      invariant c[..n as int] == a[..]
      invariant forall j: int :: 0 <= j < i as int ==> c[n as int+j] == b[j]
      invariant trace == middle + JoinSecondUpTo(n as int,i as int)
    {
      JoinSecondUpToStep(n as int,i as int);
      trace := trace + ST.LoopCheck(9,true,i as int) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(10,1,i as int) + ST.Write(11,2,(n+i) as int);
      c[n+i] := b[i];
    }
    trace := trace + ST.LoopCheck(9,false,m as int);
    reveal JoinTrace();
  }
  // Tag roles: input 0, result 1.
  ghost function TagStep(i: int): seq<int>
  { ST.LoopCheck(4,true,i) + ST.Read(5,0,i) + ST.Write(6,1,i) }
  opaque ghost function TagUpTo(n: nat): seq<int>
  { if n == 0 then [] else TagUpTo(n-1) + TagStep(n-1) }
  lemma TagUpToZero() ensures TagUpTo(0) == [] { reveal TagUpTo(); }
  lemma TagUpToStep(n: nat) ensures TagUpTo(n+1) == TagUpTo(n) + TagStep(n) { reveal TagUpTo(); }
  opaque ghost function TagTrace(length: nat): seq<int>
  {
    ST.Ops(1,0,0,0,0,0,0) + ST.Alloc(1,length+1)
    + ST.LoopBound(2,0) + ST.LoopBound(3,length) + TagUpTo(length) + ST.LoopCheck(4,false,length)
    + ST.Write(7,1,length)
  }
  method Tag(a: array<bv8>, tag: bv8) returns(b: array<bv8>, ghost trace: seq<int>)
    requires a.Length < 2147483647
    ensures fresh(b) && b[..] == a[..]+[tag]
    ensures b.Length == a.Length+1
    ensures trace == TagTrace(a.Length)
  {
    var n: T.I := a.Length as T.I;
    b := new bv8[n+1];
    trace := ST.Ops(1,0,0,0,0,0,0) + ST.Alloc(1,(n+1) as int);
    trace := trace + ST.LoopBound(2,0) + ST.LoopBound(3,n as int);
    ghost var prefix := trace;
    TagUpToZero();
    for i: T.I := 0 to n
      modifies b
      invariant forall j: int :: 0 <= j < i as int ==> b[j] == a[j]
      invariant trace == prefix + TagUpTo(i as int)
    {
      TagUpToStep(i as int);
      trace := trace + ST.LoopCheck(4,true,i as int) + ST.Read(5,0,i as int) + ST.Write(6,1,i as int);
      b[i] := a[i];
    }
    trace := trace + ST.LoopCheck(4,false,n as int);
    trace := trace + ST.Write(7,1,n as int);
    b[n] := tag;
    reveal TagTrace();
  }

  // ---------- implicit-rejection selection (branch-free) ----------
  // Roles: c 0, expected 1, candidate 2, fallback 3, result 4. The trace is a
  // constant: no event depends on the contents, in particular not on the match
  // bit c[..] == expected[..].
  ghost function SelectDiffStep(i: int): seq<int>
  { ST.LoopCheck(3,true,i) + ST.Read(4,0,i) + ST.Read(5,1,i) + ST.Ops(0,0,0,0,0,2,0) }
  opaque ghost function SelectDiffUpTo(n: nat): seq<int>
  { if n == 0 then [] else SelectDiffUpTo(n-1) + SelectDiffStep(n-1) }
  lemma SelectDiffUpToZero() ensures SelectDiffUpTo(0) == [] { reveal SelectDiffUpTo(); }
  lemma SelectDiffUpToStep(n: nat) ensures SelectDiffUpTo(n+1) == SelectDiffUpTo(n) + SelectDiffStep(n) { reveal SelectDiffUpTo(); }
  ghost function SelectOutStep(i: int): seq<int>
  { ST.LoopCheck(9,true,i) + ST.Read(10,2,i) + ST.Ops(0,0,0,0,0,1,0) + ST.Read(11,3,i) + ST.Ops(0,0,0,0,0,3,0) + ST.Write(12,4,i) }
  opaque ghost function SelectOutUpTo(n: nat): seq<int>
  { if n == 0 then [] else SelectOutUpTo(n-1) + SelectOutStep(n-1) }
  lemma SelectOutUpToZero() ensures SelectOutUpTo(0) == [] { reveal SelectOutUpTo(); }
  lemma SelectOutUpToStep(n: nat) ensures SelectOutUpTo(n+1) == SelectOutUpTo(n) + SelectOutStep(n) { reveal SelectOutUpTo(); }
  opaque ghost function SelectTrace(): seq<int>
  {
    ST.LoopBound(1,0) + ST.LoopBound(2,1088) + SelectDiffUpTo(1088) + ST.LoopCheck(3,false,1088)
    + ST.Ops(0,1,0,0,0,0,1) + ST.Alloc(6,32)
    + ST.LoopBound(7,0) + ST.LoopBound(8,32) + SelectOutUpTo(32) + ST.LoopCheck(9,false,32)
  }

  method Select(c: array<bv8>, expected: array<bv8>, candidate: array<bv8>, fallback: array<bv8>) returns(r: array<bv8>, ghost trace: seq<int>)
    requires c.Length == 1088 && expected.Length == 1088 && candidate.Length == 32 && fallback.Length == 32
    ensures fresh(r) && r.Length == 32
    ensures r[..] == (if c[..] == expected[..] then candidate[..] else fallback[..])
    ensures trace == SelectTrace()
  {
    var diff: bv8 := 0;
    trace := ST.LoopBound(1,0) + ST.LoopBound(2,1088);
    ghost var prefix := trace;
    SelectDiffUpToZero();
    for i: T.I := 0 to 1088
      invariant diff == 0 <==> c[..i as int] == expected[..i as int]
      invariant trace == prefix + SelectDiffUpTo(i as int)
    {
      SelectDiffUpToStep(i as int);
      ghost var before := diff;
      trace := trace + ST.LoopCheck(3,true,i as int) + ST.Read(4,0,i as int) + ST.Read(5,1,i as int) + ST.Ops(0,0,0,0,0,2,0);
      diff := diff | (c[i] ^ expected[i]);
      assert diff == 0 <==> before == 0 && c[i] == expected[i];
      assert c[..i as int+1] == c[..i as int]+[c[i]];
      assert expected[..i as int+1] == expected[..i as int]+[expected[i]];
    }
    trace := trace + ST.LoopCheck(3,false,1088);
    var mask := (((diff as bv64)-1) >> 56) as bv8;
    trace := trace + ST.Ops(0,1,0,0,0,0,1);
    assert mask == (if diff == 0 then 255 else 0);
    // The pinned runtime's bv64 shift branches only on its public distance;
    // bv8/bv16/bv32 right-shift helpers branch on the payload sign.
    trace := trace + ST.Alloc(6,32);
    r := new bv8[32 as T.I];
    trace := trace + ST.LoopBound(7,0) + ST.LoopBound(8,32);
    ghost var middle := trace;
    SelectOutUpToZero();
    for i: T.I := 0 to 32
      modifies r
      invariant forall j: int :: 0 <= j < i as int ==> r[j] == (if c[..] == expected[..] then candidate[j] else fallback[j])
      invariant trace == middle + SelectOutUpTo(i as int)
    {
      SelectOutUpToStep(i as int);
      trace := trace + ST.LoopCheck(9,true,i as int) + ST.Read(10,2,i as int) + ST.Ops(0,0,0,0,0,1,0) + ST.Read(11,3,i as int) + ST.Ops(0,0,0,0,0,3,0) + ST.Write(12,4,i as int);
      r[i] := (candidate[i] & mask) | (fallback[i] & !mask);
    }
    trace := trace + ST.LoopCheck(9,false,32);
    reveal SelectTrace();
  }
  // CopyInto roles: source 0, destination 1.
  ghost function CopyIntoStep(start: int, i: int): seq<int>
  { ST.LoopCheck(3,true,i) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(4,0,i) + ST.Write(5,1,start+i) }
  opaque ghost function CopyIntoUpTo(start: int, n: nat): seq<int>
  { if n == 0 then [] else CopyIntoUpTo(start,n-1) + CopyIntoStep(start,n-1) }
  lemma CopyIntoUpToZero(start: int) ensures CopyIntoUpTo(start,0) == [] { reveal CopyIntoUpTo(); }
  lemma CopyIntoUpToStep(start: int, n: nat) ensures CopyIntoUpTo(start,n+1) == CopyIntoUpTo(start,n) + CopyIntoStep(start,n) { reveal CopyIntoUpTo(); }
  opaque ghost function CopyIntoTrace(length: nat, start: int): seq<int>
  { ST.LoopBound(1,0) + ST.LoopBound(2,length) + CopyIntoUpTo(start,length) + ST.LoopCheck(3,false,length) }
  method CopyInto(a: array<bv8>, b: array<bv8>, start: T.I) returns(ghost trace: seq<int>)
    requires a != b && T.JavaLength(b.Length)
    requires 0 <= start && start as int+a.Length <= b.Length
    modifies b
    ensures b[start as int..start as int+a.Length] == a[..]
    ensures forall i | 0 <= i < b.Length && (i < start as int || start as int+a.Length <= i) :: b[i] == old(b[i])
    ensures trace == CopyIntoTrace(a.Length,start as int)
  {
    var n: T.I := a.Length as T.I;
    trace := ST.LoopBound(1,0) + ST.LoopBound(2,n as int);
    ghost var prefix := trace;
    CopyIntoUpToZero(start as int);
    for i: T.I := 0 to n
      modifies b
      invariant forall j: int :: 0 <= j < i as int ==> b[start as int+j] == a[j]
      invariant forall j: int :: 0 <= j < b.Length && (j < start as int || start as int+n as int <= j) ==> b[j] == old(b[j])
      invariant trace == prefix + CopyIntoUpTo(start as int,i as int)
    {
      CopyIntoUpToStep(start as int,i as int);
      trace := trace + ST.LoopCheck(3,true,i as int) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(4,0,i as int) + ST.Write(5,1,(start+i) as int);
      b[start+i] := a[i];
    }
    trace := trace + ST.LoopCheck(3,false,n as int);
    reveal CopyIntoTrace();
  }
  ghost function ModelSample(r: S.Result<array<T.I>>): S.Result<seq<int>>
    reads if r.Success? then {r.value} else {}
  { if r.Success? then S.Success(T.Ints(r.value)) else S.Failure(r.reason) }
  ghost function ModelMatrix(r: S.Result<array<array<T.I>>>): S.Result<seq<seq<int>>>
    reads if r.Success? then PolyObjects(r.value) else {}
  { if r.Success? then S.Success(Polys(r.value)) else S.Failure(r.reason) }
  ghost function ModelPublic(r: S.Result<PublicKey>): S.Result<S.PublicKey>
    reads if r.Success? then r.value.Repr() else {}
  { if r.Success? then S.Success(r.value.Model()) else S.Failure(r.reason) }
  ghost function ModelSecret(r: S.Result<SecretKey>): S.Result<S.SecretKey>
    reads if r.Success? then r.value.Repr() else {}
  { if r.Success? then S.Success(r.value.Model()) else S.Failure(r.reason) }
  ghost function ModelBytes(r: S.Result<array<bv8>>): S.Result<seq<bv8>>
    reads if r.Success? then {r.value} else {}
  { if r.Success? then S.Success(r.value[..]) else S.Failure(r.reason) }
  datatype Encapsulation = Encapsulation(key: array<bv8>, ciphertext: array<bv8>)
  ghost function ModelEncapsulation(r: S.Result<Encapsulation>): S.Result<S.Encapsulation>
    reads if r.Success? then {r.value.key,r.value.ciphertext} else {}
  { if r.Success? then S.Success(S.Encapsulation(r.value.key[..],r.value.ciphertext[..])) else S.Failure(r.reason) }

  // Released values of one rejection-sampled prefix (840 XOF bytes of public
  // rho): the number of coefficients Feed keeps (256 when it fills the
  // polynomial) and Feed's own released acceptance pattern.
  ghost function SampleKept(bytes: seq<bv8>): int
    ensures 0 <= SampleKept(bytes) <= 256
  {
    var r := S.S.Feed([],bytes);
    if r.Full? then 256 else if r.NeedMore? && |r.coeffs| < 256 then |r.coeffs| else 0
  }
  ghost function SamplePattern(bytes: seq<bv8>): seq<bool>
    ensures |SamplePattern(bytes)| == 2*(|bytes|/3)
  { NS.AcceptPattern(bytes) }

  // ---------- noise and matrix sampling ----------
  opaque ghost function NoiseTrace(): seq<int>
  {
    ST.Call(1,6,2) + TagTrace(32) + ST.Call(2,1112,3) + X.XofTrace(136,33,128)
    + ST.Call(3,1202,1) + NS.Cbd2Trace() + ST.Call(4,1,1) + WipeBytesTrace(33) + ST.Call(5,1,1) + WipeBytesTrace(128)
  }
  method Noise(seed: array<bv8>, nonce: T.I) returns(r: array<T.I>, ghost trace: seq<int>)
    requires seed.Length == 32 && 0 <= nonce < 256
    ensures fresh(r) && T.Canonical(r) && T.Ints(r) == S.Noise(seed[..],nonce as int)
    ensures trace == NoiseTrace()
  {
    var input, tagTrace := Tag(seed,nonce as bv8);
    trace := ST.Call(1,6,2) + tagTrace;
    var bytes, xofTrace := X.Xof(136,input,128);
    trace := trace + ST.Call(2,1112,3) + xofTrace;
    ghost var cbdTrace: seq<int>;
    r, cbdTrace := NS.Cbd2(bytes);
    trace := trace + ST.Call(3,1202,1) + cbdTrace;
    var inputWipe := WipeBytes(input);
    trace := trace + ST.Call(4,1,1) + inputWipe;
    var bytesWipe := WipeBytes(bytes);
    trace := trace + ST.Call(5,1,1) + bytesWipe;
    assert ZeroBytes(input) && ZeroBytes(bytes);
    reveal NoiseTrace();
  }
  // SamplePrefix roles: the sampled coefficients 0.
  opaque ghost function SamplePrefixTrace(kept: int, pattern: seq<bool>): seq<int>
    requires 0 <= kept <= 256 && |pattern| == 560
  {
    ST.Alloc(1,0) + ST.Call(2,1203,2) + NS.FeedTrace(0,0,false,840,pattern) + ST.Branch(3,kept == 256)
    + (if kept == 256 then [] else ST.Call(4,2,1) + WipeIntsTrace(kept))
  }
  method SamplePrefix(bytes: array<bv8>) returns(r: S.Result<array<T.I>>, ghost trace: seq<int>)
    requires bytes.Length == 840
    ensures ModelSample(r) == S.SamplePrefix(bytes[..])
    ensures r.Success? ==> fresh(r.value) && T.Canonical(r.value)
    ensures trace == SamplePrefixTrace(SampleKept(bytes[..]),SamplePattern(bytes[..]))
  {
    var empty := new T.I[0 as T.I];
    trace := ST.Alloc(1,0);
    var sample, feedTrace := NS.Feed(empty,bytes);
    assert T.Ints(empty) == [] && T.Bytes(bytes) == bytes[..];
    assert NC.FirstInvalid(T.Ints(empty)) == 0 && !NS.FirstNegative(T.Ints(empty));
    trace := trace + ST.Call(2,1203,2) + feedTrace;
    assert sample.Full? || sample.NeedMore?;
    assert sample.Full? <==> SampleKept(bytes[..]) == 256;
    trace := trace + ST.Branch(3,sample.Full?);
    if sample.Full? { NativeCanonical(sample.coeffs); reveal SamplePrefixTrace(); r := S.Success(sample.coeffs); return; }
    assert SampleKept(bytes[..]) == sample.coeffs.Length;
    var wipeTrace := WipeInts(sample.coeffs);
    trace := trace + ST.Call(4,2,1) + wipeTrace;
    assert ZeroInts(sample.coeffs);
    reveal SamplePrefixTrace();
    r := S.Failure(S.RejectionLimit); return;
  }
  // Released: the rejection-sampling schedule of the seed rho (public except
  // on KeyGen's RejectionLimit path; see KeyGenRelease).
  ghost function SampleRelease(rho: seq<bv8>, i: int, j: int): int
    requires |rho| == 32 && 0 <= i < 3 && 0 <= j < 3
    ensures 0 <= SampleRelease(rho,i,j) <= 256
  { SampleKept(SX.Xof(168,rho+[j as bv8,i as bv8],840)) }
  // Released: Feed's acceptance pattern on the same 840 bytes of rho.
  ghost function SamplePatternRelease(rho: seq<bv8>, i: int, j: int): seq<bool>
    requires |rho| == 32 && 0 <= i < 3 && 0 <= j < 3
    ensures |SamplePatternRelease(rho,i,j)| == 560
  { SamplePattern(SX.Xof(168,rho+[j as bv8,i as bv8],840)) }
  lemma SampleReleaseReady(rho: seq<bv8>, i: int, j: int)
    requires |rho| == 32 && 0 <= i < 3 && 0 <= j < 3
    ensures S.Sample(rho,i,j).Success? <==> SampleRelease(rho,i,j) == 256
  {}
  opaque ghost function SampleTrace(kept: int, pattern: seq<bool>): seq<int>
    requires 0 <= kept <= 256 && |pattern| == 560
  {
    ST.Call(1,6,2) + TagTrace(32) + ST.Call(2,6,2) + TagTrace(33) + ST.Call(3,1112,3) + X.XofTrace(168,34,840)
    + ST.Call(4,10,1) + SamplePrefixTrace(kept,pattern)
    + ST.Call(5,1,1) + WipeBytesTrace(33) + ST.Call(6,1,1) + WipeBytesTrace(34) + ST.Call(7,1,1) + WipeBytesTrace(840)
  }
  method Sample(rho: array<bv8>, i: T.I, j: T.I) returns(r: S.Result<array<T.I>>, ghost trace: seq<int>)
    requires rho.Length == 32 && 0 <= i < 3 && 0 <= j < 3
    ensures ModelSample(r) == S.Sample(rho[..],i as int,j as int)
    ensures r.Success? ==> fresh(r.value) && T.Canonical(r.value)
    ensures trace == SampleTrace(SampleRelease(rho[..],i as int,j as int),SamplePatternRelease(rho[..],i as int,j as int))
  {
    var first, firstTrace := Tag(rho,j as bv8);
    trace := ST.Call(1,6,2) + firstTrace;
    var input, inputTrace := Tag(first,i as bv8);
    trace := trace + ST.Call(2,6,2) + inputTrace;
    assert input[..] == rho[..]+[j as bv8,i as bv8];
    var bytes, xofTrace := X.Xof(168,input,840);
    trace := trace + ST.Call(3,1112,3) + xofTrace;
    ghost var prefixTrace: seq<int>;
    r, prefixTrace := SamplePrefix(bytes);
    trace := trace + ST.Call(4,10,1) + prefixTrace;
    assert ModelSample(r) == S.Sample(rho[..],i as int,j as int);
    var firstWipe := WipeBytes(first);
    trace := trace + ST.Call(5,1,1) + firstWipe;
    var inputWipe := WipeBytes(input);
    trace := trace + ST.Call(6,1,1) + inputWipe;
    var bytesWipe := WipeBytes(bytes);
    trace := trace + ST.Call(7,1,1) + bytesWipe;
    assert ZeroBytes(first) && ZeroBytes(input) && ZeroBytes(bytes);
    reveal SampleTrace();
  }
  // Released: the schedule of all nine matrix entries of rho.
  ghost function MatrixRelease(rho: seq<bv8>): seq<int>
    requires |rho| == 32
    ensures |MatrixRelease(rho)| == 9 && forall k | 0 <= k < 9 :: 0 <= MatrixRelease(rho)[k] <= 256
  { seq(9,k requires 0 <= k < 9 => SampleRelease(rho,k/3,k%3)) }
  // Released: the nine acceptance patterns of rho.
  ghost function MatrixPatterns(rho: seq<bv8>): seq<seq<bool>>
    requires |rho| == 32
    ensures ValidPatterns(MatrixPatterns(rho))
  { seq(9,k requires 0 <= k < 9 => SamplePatternRelease(rho,k/3,k%3)) }
  ghost predicate ValidPatterns(pats: seq<seq<bool>>)
  { |pats| == 9 && forall k | 0 <= k < 9 :: |pats[k]| == 560 }
  ghost function ShapePatterns(): seq<seq<bool>>
    ensures ValidPatterns(ShapePatterns())
  { seq(9,k => seq(560,h => false)) }
  ghost predicate ValidRelease(rel: seq<int>)
  { |rel| == 9 && forall k | 0 <= k < 9 :: 0 <= rel[k] <= 256 }
  // The index of the first entry whose sampling fails (9 when none fails).
  ghost function FirstRejected(rel: seq<int>, k: nat): nat
    requires ValidRelease(rel) && k <= 9
    ensures k <= FirstRejected(rel,k) <= 9
    ensures forall h | k <= h < FirstRejected(rel,k) :: rel[h] == 256
    ensures FirstRejected(rel,k) < 9 ==> rel[FirstRejected(rel,k)] != 256
    decreases 9-k
  { if k == 9 then 9 else if rel[k] != 256 then k else FirstRejected(rel,k+1) }
  lemma FirstRejectedIs(rel: seq<int>, k: nat, f: nat)
    requires ValidRelease(rel) && k <= f <= 9
    requires forall h | k <= h < f :: rel[h] == 256
    requires f < 9 ==> rel[f] != 256
    ensures FirstRejected(rel,k) == f
    decreases f-k
  { if k < f { FirstRejectedIs(rel,k+1,f); } }
  lemma MatrixReadyRelease(rho: seq<bv8>)
    requires |rho| == 32
    ensures S.MatrixReady(rho) <==> FirstRejected(MatrixRelease(rho),0) == 9
  {
    var rel := MatrixRelease(rho);
    forall k | 0 <= k < 9 ensures S.Sample(rho,k/3,k%3).Success? <==> rel[k] == 256 { SampleReleaseReady(rho,k/3,k%3); }
  }
  // Lengths of the partially sampled matrix when entry k is rejected.
  ghost function PartialShape(k: int): seq<int>
  { seq(9,h => if h < k then 256 else 0) }
  ghost function ExpandMatrixStep(k: int, pattern: seq<bool>): seq<int>
    requires 0 <= k < 9 && |pattern| == 560
  { ST.LoopCheck(5,true,k) + ST.Ops(0,0,0,1,1,0,0) + ST.Call(6,11,3) + SampleTrace(256,pattern) + ST.Branch(7,false) + ST.Write(9,1,k) }
  opaque ghost function ExpandMatrixUpTo(pats: seq<seq<bool>>, n: nat): seq<int>
    requires ValidPatterns(pats) && n <= 9
  { if n == 0 then [] else ExpandMatrixUpTo(pats,n-1) + ExpandMatrixStep(n-1,pats[n-1]) }
  lemma ExpandMatrixUpToZero(pats: seq<seq<bool>>) requires ValidPatterns(pats) ensures ExpandMatrixUpTo(pats,0) == [] { reveal ExpandMatrixUpTo(); }
  lemma ExpandMatrixUpToStep(pats: seq<seq<bool>>, n: nat) requires ValidPatterns(pats) && n < 9 ensures ExpandMatrixUpTo(pats,n+1) == ExpandMatrixUpTo(pats,n) + ExpandMatrixStep(n,pats[n]) { reveal ExpandMatrixUpTo(); }
  opaque ghost function ExpandMatrixTrace(rel: seq<int>, pats: seq<seq<bool>>): seq<int>
    requires ValidRelease(rel) && ValidPatterns(pats)
  {
    var f := FirstRejected(rel,0);
    ST.Alloc(1,0) + ST.Alloc(2,9) + ST.LoopBound(3,0) + ST.LoopBound(4,9) + ExpandMatrixUpTo(pats,f)
    + (if f == 9 then ST.LoopCheck(5,false,9) else
       ST.LoopCheck(5,true,f) + ST.Ops(0,0,0,1,1,0,0) + ST.Call(6,11,3) + SampleTrace(rel[f],pats[f]) + ST.Branch(7,true)
       + ST.Call(8,3,1) + WipePolysTrace(PartialShape(f)))
  }
  // ExpandMatrix roles: rho 0, matrix 1.
  method {:isolate_assertions} ExpandMatrix(rho: array<bv8>) returns(r: S.Result<array<array<T.I>>>, ghost trace: seq<int>)
    requires rho.Length == 32
    ensures r.Success? <==> S.MatrixReady(rho[..])
    ensures r.Success? ==> Vec(r.value,9) && Distinct(r.value) && Polys(r.value) == S.Matrix(rho[..])
    ensures r.Success? ==> fresh(PolyObjects(r.value))
    ensures r.Failure? ==> r.reason == S.RejectionLimit
    ensures trace == ExpandMatrixTrace(MatrixRelease(rho[..]),MatrixPatterns(rho[..]))
  {
    ghost var rel := MatrixRelease(rho[..]);
    ghost var pats := MatrixPatterns(rho[..]);
    var empty := new T.I[0 as T.I];
    trace := ST.Alloc(1,0);
    var a := new array<T.I>[9 as T.I](i => empty);
    trace := trace + ST.Alloc(2,9);
    trace := trace + ST.LoopBound(3,0) + ST.LoopBound(4,9);
    ghost var prefix := trace;
    ExpandMatrixUpToZero(pats);
    for k: T.I := 0 to 9
      invariant fresh(PolyObjects(a))
      invariant forall h: int :: 0 <= h < k as int ==> S.Sample(rho[..],h/3,h%3) == S.Success(T.Ints(a[h]))
      invariant forall h: int :: 0 <= h < k as int ==> T.Canonical(a[h])
      invariant forall h: int :: k as int <= h < 9 ==> a[h] == empty
      invariant forall h,l: int :: 0 <= h < l < k as int ==> a[h] != a[l]
      invariant empty.Length == 0
      invariant forall h: int :: 0 <= h < k as int ==> rel[h] == 256
      invariant trace == prefix + ExpandMatrixUpTo(pats,k as int)
    {
      trace := trace + ST.LoopCheck(5,true,k as int) + ST.Ops(0,0,0,1,1,0,0) + ST.Call(6,11,3);
      var sample, sampleTrace := Sample(rho,k/3,k%3);
      trace := trace + sampleTrace + ST.Branch(7,sample.Failure?);
      SampleReleaseReady(rho[..],(k/3) as int,(k%3) as int);
      assert rel[k] == SampleRelease(rho[..],(k/3) as int,(k%3) as int);
      assert pats[k] == SamplePatternRelease(rho[..],(k/3) as int,(k%3) as int);
      if sample.Failure? {
        assert !S.MatrixReady(rho[..]);
        assert Lengths(a) == PartialShape(k as int);
        assert fresh(PolyObjects(a));
        var wipeTrace := WipePolys(a);
        trace := trace + ST.Call(8,3,1) + wipeTrace;
        assert forall h | 0 <= h < a.Length :: ZeroInts(a[h]);
        FirstRejectedIs(rel,0,k as int);
        reveal ExpandMatrixTrace();
        r := S.Failure(S.RejectionLimit); return;
      }
      ExpandMatrixUpToStep(pats,k as int);
      trace := trace + ST.Write(9,1,k as int);
      a[k] := sample.value;
    }
    trace := trace + ST.LoopCheck(5,false,9);
    assert S.MatrixReady(rho[..]);
    assert Polys(a) == S.Matrix(rho[..]);
    FirstRejectedIs(rel,0,9);
    reveal ExpandMatrixTrace();
    r := S.Success(a); return;
  }
  // ---------- polynomial vectors ----------
  // For d in {1,4,10} the released first-invalid index of NativeCodec.Decode is
  // always 256 (NativeCodec.DecodeFirstInvalidNonModulus): nothing is released.
  opaque ghost function ExpandTrace(d: T.I): seq<int>
  { ST.Call(1,1327,2) + NC.DecodeAndDecompressTrace(d,32*(d as int),256) }
  method Expand(bytes: array<bv8>, d: T.I) returns(f: array<T.I>, ghost trace: seq<int>)
    requires (d == 1 || d == 4 || d == 10) && bytes.Length == 32*(d as int)
    ensures fresh(f) && T.Canonical(f) && T.Ints(f) == S.Expanded(bytes[..],d as int)
    ensures trace == ExpandTrace(d)
  {
    NC.DecodeFirstInvalidNonModulus(T.Bytes(bytes),d as int);
    var decoded, decodeTrace := NC.DecodeAndDecompress(bytes,d);
    trace := ST.Call(1,1327,2) + decodeTrace;
    assert decoded.Decoded?;
    f := decoded.words;
    reveal ExpandTrace();
  }
  // EncodeVector roles: vector 0, result 1, encoded part 2.
  ghost function EncodeVectorStep(d: T.I, i: int): seq<int>
    requires C.Width(d as int)
  {
    ST.LoopCheck(4,true,i) + ST.Read(5,0,i) + ST.Call(6,1326,2) + NC.CompressAndEncodeTrace(d)
    + ST.Ops(0,0,2,0,0,0,0) + ST.Call(7,8,3) + CopyIntoTrace(32*(d as int),i*32*(d as int))
    + ST.Call(8,1,1) + WipeBytesTrace(32*(d as int))
  }
  opaque ghost function EncodeVectorUpTo(d: T.I, n: nat): seq<int>
    requires C.Width(d as int)
  { if n == 0 then [] else EncodeVectorUpTo(d,n-1) + EncodeVectorStep(d,n-1) }
  lemma EncodeVectorUpToZero(d: T.I) requires C.Width(d as int) ensures EncodeVectorUpTo(d,0) == [] { reveal EncodeVectorUpTo(); }
  lemma EncodeVectorUpToStep(d: T.I, n: nat) requires C.Width(d as int) ensures EncodeVectorUpTo(d,n+1) == EncodeVectorUpTo(d,n) + EncodeVectorStep(d,n) { reveal EncodeVectorUpTo(); }
  opaque ghost function EncodeVectorTrace(d: T.I): seq<int>
    requires C.Width(d as int)
  {
    ST.Ops(0,0,1,0,0,0,0) + ST.Alloc(1,96*(d as int))
    + ST.LoopBound(2,0) + ST.LoopBound(3,3) + EncodeVectorUpTo(d,3) + ST.LoopCheck(4,false,3)
  }
  method {:isolate_assertions} EncodeVector(a: array<array<T.I>>, d: T.I) returns(r: array<bv8>, ghost trace: seq<int>)
    requires Vec(a,3) && C.Width(d as int)
    ensures fresh(r) && r[..] == S.EncodedVector(Polys(a),d as int,3) && r.Length == 96*(d as int)
    ensures trace == EncodeVectorTrace(d)
  {
    ghost var model := Polys(a);
    r := new bv8[96*d];
    trace := ST.Ops(0,0,1,0,0,0,0) + ST.Alloc(1,(96*d) as int);
    trace := trace + ST.LoopBound(2,0) + ST.LoopBound(3,3);
    ghost var prefix := trace;
    EncodeVectorUpToZero(d);
    ByteOutsidePolys(r,a);
    for i: T.I := 0 to 3
      modifies r
      invariant Polys(a) == model
      invariant r[..(i as int)*32*(d as int)] == S.EncodedVector(model,d as int,i as int)
      invariant trace == prefix + EncodeVectorUpTo(d,i as int)
    {
      EncodeVectorUpToStep(d,i as int);
      assert T.Ints(a[i]) == model[i as int];
      trace := trace + ST.LoopCheck(4,true,i as int) + ST.Read(5,0,i as int) + ST.Call(6,1326,2);
      var bytes, encodeTrace := NC.CompressAndEncode(a[i],d);
      trace := trace + encodeTrace;
      ghost var part := bytes[..];
      ByteOutsidePolys(bytes,a);
      trace := trace + ST.Ops(0,0,2,0,0,0,0) + ST.Call(7,8,3);
      var copyTrace := CopyInto(bytes,r,i*32*d);
      trace := trace + copyTrace;
      assert r[..((i as int)+1)*32*(d as int)] == S.EncodedVector(model,d as int,i as int)+part;
      assert S.EncodedVector(model,d as int,(i as int)+1) == S.EncodedVector(model,d as int,i as int)+part;
      var wipeTrace := WipeBytes(bytes);
      trace := trace + ST.Call(8,1,1) + wipeTrace;
    }
    trace := trace + ST.LoopCheck(4,false,3);
    reveal EncodeVectorTrace();
  }
  // NoiseVector roles: result 0.
  ghost function NoiseVectorStep(ntt: bool, i: int): seq<int>
  {
    ST.LoopCheck(5,true,i) + ST.Ops(1,0,0,0,0,0,0) + ST.Call(6,9,2) + NoiseTrace() + ST.Branch(7,ntt)
    + (if ntt then ST.Call(8,1617,1) + NP.NttTrace() + ST.Call(9,2,1) + WipeIntsTrace(256) else [])
    + ST.Write(10,0,i)
  }
  opaque ghost function NoiseVectorUpTo(ntt: bool, n: nat): seq<int>
  { if n == 0 then [] else NoiseVectorUpTo(ntt,n-1) + NoiseVectorStep(ntt,n-1) }
  lemma NoiseVectorUpToZero(ntt: bool) ensures NoiseVectorUpTo(ntt,0) == [] { reveal NoiseVectorUpTo(); }
  lemma NoiseVectorUpToStep(ntt: bool, n: nat) ensures NoiseVectorUpTo(ntt,n+1) == NoiseVectorUpTo(ntt,n) + NoiseVectorStep(ntt,n) { reveal NoiseVectorUpTo(); }
  opaque ghost function NoiseVectorTrace(ntt: bool): seq<int>
  { ST.Alloc(1,0) + ST.Alloc(2,3) + ST.LoopBound(3,0) + ST.LoopBound(4,3) + NoiseVectorUpTo(ntt,3) + ST.LoopCheck(5,false,3) }
  method {:isolate_assertions} NoiseVector(seed: array<bv8>, start: T.I, ntt: bool) returns(a: array<array<T.I>>, ghost trace: seq<int>)
    requires seed.Length == 32 && 0 <= start <= 253
    ensures fresh(PolyObjects(a)) && Vec(a,3) && Distinct(a)
    ensures Polys(a) == S.NoiseVector(seed[..],start as int,ntt)
    ensures trace == NoiseVectorTrace(ntt)
  {
    ghost var model := S.NoiseVector(seed[..],start as int,ntt);
    var empty := new T.I[0 as T.I];
    trace := ST.Alloc(1,0);
    a := new array<T.I>[3 as T.I](i => empty);
    trace := trace + ST.Alloc(2,3);
    trace := trace + ST.LoopBound(3,0) + ST.LoopBound(4,3);
    ghost var prefix := trace;
    NoiseVectorUpToZero(ntt);
    for i: T.I := 0 to 3
      modifies a
      invariant fresh(PolyObjects(a))
      invariant forall j: int :: 0 <= j < i as int ==> T.Canonical(a[j])
      invariant forall j: int :: 0 <= j < i as int ==> T.Ints(a[j]) == model[j]
      invariant forall j,k: int :: 0 <= j < k < i as int ==> a[j] != a[k]
      invariant trace == prefix + NoiseVectorUpTo(ntt,i as int)
    {
      NoiseVectorUpToStep(ntt,i as int);
      trace := trace + ST.LoopCheck(5,true,i as int) + ST.Ops(1,0,0,0,0,0,0) + ST.Call(6,9,2);
      var f, noiseTrace := Noise(seed,start+i);
      trace := trace + noiseTrace + ST.Branch(7,ntt);
      if ntt {
        var transformed, nttTrace := NP.Ntt(f);
        trace := trace + ST.Call(8,1617,1) + nttTrace;
        var wipeTrace := WipeInts(f);
        trace := trace + ST.Call(9,2,1) + wipeTrace;
        f := transformed;
      }
      assert T.Ints(f) == model[i as int];
      trace := trace + ST.Write(10,0,i as int);
      a[i] := f;
    }
    trace := trace + ST.LoopCheck(5,false,3);
    reveal NoiseVectorTrace();
  }
  // A fresh reference view; its coefficient arrays remain borrowed and are
  // never wiped or changed through the view. Roles: matrix 0, view 1.
  ghost function RowStep(i: int, transposed: bool, j: int): seq<int>
  {
    ST.LoopCheck(5,true,j) + ST.Branch(6,transposed)
    + (if transposed then ST.Ops(1,0,1,0,0,0,0) else ST.Ops(1,0,1,0,0,0,0))
    + ST.Read(7,0,if transposed then 3*j+i else 3*i+j) + ST.Write(8,1,j)
  }
  opaque ghost function RowUpTo(i: int, transposed: bool, n: nat): seq<int>
  { if n == 0 then [] else RowUpTo(i,transposed,n-1) + RowStep(i,transposed,n-1) }
  lemma RowUpToZero(i: int, transposed: bool) ensures RowUpTo(i,transposed,0) == [] { reveal RowUpTo(); }
  lemma RowUpToStep(i: int, transposed: bool, n: nat) ensures RowUpTo(i,transposed,n+1) == RowUpTo(i,transposed,n) + RowStep(i,transposed,n) { reveal RowUpTo(); }
  opaque ghost function RowTrace(i: int, transposed: bool): seq<int>
  { ST.Read(1,0,0) + ST.Alloc(2,3) + ST.LoopBound(3,0) + ST.LoopBound(4,3) + RowUpTo(i,transposed,3) + ST.LoopCheck(5,false,3) }
  method Row(a: array<array<T.I>>, i: T.I, transposed: bool) returns(r: array<array<T.I>>, ghost trace: seq<int>)
    requires Vec(a,9) && 0 <= i < 3
    ensures fresh(r) && Vec(r,3) && Polys(r) == S.Row(Polys(a),i as int,transposed)
    ensures forall j | 0 <= j < 3 :: r[j] == a[if transposed then 3*j+i as int else 3*(i as int)+j]
    ensures trace == RowTrace(i as int,transposed)
  {
    var first := a[0];
    trace := ST.Read(1,0,0);
    r := new array<T.I>[3 as T.I](j => first);
    trace := trace + ST.Alloc(2,3);
    trace := trace + ST.LoopBound(3,0) + ST.LoopBound(4,3);
    ghost var prefix := trace;
    RowUpToZero(i as int,transposed);
    for j: T.I := 0 to 3
      modifies r
      invariant forall k: int :: 0 <= k < j as int ==> r[k] == a[if transposed then 3*k+i as int else 3*(i as int)+k]
      invariant trace == prefix + RowUpTo(i as int,transposed,j as int)
    {
      RowUpToStep(i as int,transposed,j as int);
      trace := trace + ST.LoopCheck(5,true,j as int) + ST.Branch(6,transposed)
        + (if transposed then ST.Ops(1,0,1,0,0,0,0) else ST.Ops(1,0,1,0,0,0,0))
        + ST.Read(7,0,(if transposed then 3*j+i else 3*i+j) as int) + ST.Write(8,1,j as int);
      r[j] := a[if transposed then 3*j+i else 3*i+j];
    }
    trace := trace + ST.LoopCheck(5,false,3);
    reveal RowTrace();
  }
  // CopyInts roles: source 0, destination 1.
  ghost function CopyIntsStep(i: int): seq<int>
  { ST.LoopCheck(3,true,i) + ST.Read(4,0,i) + ST.Write(5,1,i) }
  opaque ghost function CopyIntsUpTo(n: nat): seq<int>
  { if n == 0 then [] else CopyIntsUpTo(n-1) + CopyIntsStep(n-1) }
  lemma CopyIntsUpToZero() ensures CopyIntsUpTo(0) == [] { reveal CopyIntsUpTo(); }
  lemma CopyIntsUpToStep(n: nat) ensures CopyIntsUpTo(n+1) == CopyIntsUpTo(n) + CopyIntsStep(n) { reveal CopyIntsUpTo(); }
  opaque ghost function CopyIntsTrace(length: nat): seq<int>
  { ST.LoopBound(1,0) + ST.LoopBound(2,length) + CopyIntsUpTo(length) + ST.LoopCheck(3,false,length) }
  method CopyInts(a: array<T.I>, b: array<T.I>) returns(ghost trace: seq<int>)
    requires a != b && a.Length == b.Length && T.JavaLength(a.Length)
    modifies b
    ensures T.Ints(b) == T.Ints(a) && b[..] == a[..]
    ensures T.Canonical(a) ==> T.Canonical(b)
    ensures trace == CopyIntsTrace(a.Length)
  {
    var n: T.I := a.Length as T.I;
    trace := ST.LoopBound(1,0) + ST.LoopBound(2,n as int);
    ghost var prefix := trace;
    CopyIntsUpToZero();
    for i: T.I := 0 to n
      modifies b
      invariant forall j: int :: 0 <= j < i as int ==> b[j] == a[j]
      invariant trace == prefix + CopyIntsUpTo(i as int)
    {
      CopyIntsUpToStep(i as int);
      trace := trace + ST.LoopCheck(3,true,i as int) + ST.Read(4,0,i as int) + ST.Write(5,1,i as int);
      b[i] := a[i];
    }
    trace := trace + ST.LoopCheck(3,false,n as int);
    reveal CopyIntsTrace();
  }
  opaque ghost function DotStepTrace(): seq<int>
  { ST.Call(1,1620,2) + NP.NttMulTrace() + ST.Call(2,1622,2) + NP.AddTrace() + ST.Call(3,2,1) + WipeIntsTrace(256) }
  method {:isolate_assertions} DotStep(accumulator: array<T.I>, a: array<T.I>, b: array<T.I>) returns(r: array<T.I>, ghost trace: seq<int>)
    requires T.Canonical(accumulator) && T.Canonical(a) && T.Canonical(b)
    ensures fresh(r) && T.Canonical(r)
    ensures T.Ints(r) == P.Add(T.Ints(accumulator),P.NttMul(T.Ints(a),T.Ints(b)))
    ensures trace == DotStepTrace()
  {
    var term, nttMulTrace := NP.NttMul(a,b);
    trace := ST.Call(1,1620,2) + nttMulTrace;
    ghost var addTrace: seq<int>;
    r, addTrace := NP.Add(accumulator,term);
    trace := trace + ST.Call(2,1622,2) + addTrace;
    var wipeTrace := WipeInts(term);
    trace := trace + ST.Call(3,2,1) + wipeTrace;
    reveal DotStepTrace();
  }
  // Dot roles: a 0, b 1, accumulator 2.
  ghost function DotZeroStep(i: int): seq<int>
  { ST.LoopCheck(4,true,i) + ST.Write(5,2,i) }
  opaque ghost function DotZeroUpTo(n: nat): seq<int>
  { if n == 0 then [] else DotZeroUpTo(n-1) + DotZeroStep(n-1) }
  lemma DotZeroUpToZero() ensures DotZeroUpTo(0) == [] { reveal DotZeroUpTo(); }
  lemma DotZeroUpToStep(n: nat) ensures DotZeroUpTo(n+1) == DotZeroUpTo(n) + DotZeroStep(n) { reveal DotZeroUpTo(); }
  ghost function DotSumStep(i: int): seq<int>
  {
    ST.LoopCheck(8,true,i) + ST.Read(9,0,i) + ST.Read(10,1,i) + ST.Call(11,18,3) + DotStepTrace()
    + ST.Call(12,17,2) + CopyIntsTrace(256) + ST.Call(13,2,1) + WipeIntsTrace(256)
  }
  opaque ghost function DotSumUpTo(n: nat): seq<int>
  { if n == 0 then [] else DotSumUpTo(n-1) + DotSumStep(n-1) }
  lemma DotSumUpToZero() ensures DotSumUpTo(0) == [] { reveal DotSumUpTo(); }
  lemma DotSumUpToStep(n: nat) ensures DotSumUpTo(n+1) == DotSumUpTo(n) + DotSumStep(n) { reveal DotSumUpTo(); }
  opaque ghost function DotTrace(): seq<int>
  {
    ST.Alloc(1,256) + ST.LoopBound(2,0) + ST.LoopBound(3,256) + DotZeroUpTo(256) + ST.LoopCheck(4,false,256)
    + ST.LoopBound(6,0) + ST.LoopBound(7,3) + DotSumUpTo(3) + ST.LoopCheck(8,false,3)
  }
  method {:isolate_assertions} Dot(a: array<array<T.I>>, b: array<array<T.I>>) returns(r: array<T.I>, ghost trace: seq<int>)
    requires Vec(a,3) && Vec(b,3)
    ensures fresh(r) && T.Canonical(r) && T.Ints(r) == S.Dot(Polys(a),Polys(b),3)
    ensures trace == DotTrace()
  {
    ghost var modelA := Polys(a);
    ghost var modelB := Polys(b);
    r := new T.I[256 as T.I];
    trace := ST.Alloc(1,256);
    assert r !in PolyObjects(a)+PolyObjects(b);
    trace := trace + ST.LoopBound(2,0) + ST.LoopBound(3,256);
    ghost var prefix := trace;
    DotZeroUpToZero();
    for i: T.I := 0 to 256
      modifies r
      invariant forall j: int :: 0 <= j < i as int ==> r[j] == 0
      invariant trace == prefix + DotZeroUpTo(i as int)
    {
      DotZeroUpToStep(i as int);
      trace := trace + ST.LoopCheck(4,true,i as int) + ST.Write(5,2,i as int);
      r[i] := 0;
    }
    trace := trace + ST.LoopCheck(4,false,256);
    trace := trace + ST.LoopBound(6,0) + ST.LoopBound(7,3);
    ghost var middle := trace;
    DotSumUpToZero();
    for i: T.I := 0 to 3
      modifies r
      invariant fresh(r) && T.Canonical(r)
      invariant Polys(a) == modelA && Polys(b) == modelB
      invariant T.Ints(r) == S.Dot(modelA,modelB,i as int)
      invariant trace == middle + DotSumUpTo(i as int)
    {
      DotSumUpToStep(i as int);
      trace := trace + ST.LoopCheck(8,true,i as int) + ST.Read(9,0,i as int) + ST.Read(10,1,i as int) + ST.Call(11,18,3);
      var next, stepTrace := DotStep(r,a[i],b[i]);
      trace := trace + stepTrace;
      var copyTrace := CopyInts(next,r);
      trace := trace + ST.Call(12,17,2) + copyTrace;
      var wipeTrace := WipeInts(next);
      trace := trace + ST.Call(13,2,1) + wipeTrace;
    }
    trace := trace + ST.LoopCheck(8,false,3);
    reveal DotTrace();
  }
  ghost function RowProducts(a: seq<seq<int>>, b: seq<seq<int>>, e: seq<seq<int>>, transposed: bool, inverse: bool): seq<seq<int>>
    requires S.Vec(a,9) && S.Vec(b,3) && S.Vec(e,3)
    ensures S.Vec(RowProducts(a,b,e,transposed,inverse),3)
  {
    seq(3,i requires 0 <= i < 3 => P.Add(
      if inverse then P.InverseNtt(S.Dot(S.Row(a,i,transposed),b,3)) else S.Dot(S.Row(a,i,transposed),b,3),e[i]))
  }
  opaque ghost function RowProductTrace(i: int, transposed: bool, inverse: bool): seq<int>
  {
    ST.Call(1,16,3) + RowTrace(i,transposed) + ST.Call(2,19,2) + DotTrace() + ST.Branch(3,inverse)
    + (if inverse then ST.Call(4,1618,1) + NP.InverseNttTrace() + ST.Call(5,2,1) + WipeIntsTrace(256) else [])
    + ST.Call(6,1622,2) + NP.AddTrace() + ST.Call(7,2,1) + WipeIntsTrace(256)
  }
  method RowProduct(a: array<array<T.I>>, b: array<array<T.I>>, e: array<T.I>, i: T.I, transposed: bool, inverse: bool) returns(r: array<T.I>, ghost trace: seq<int>)
    requires Vec(a,9) && Vec(b,3) && T.Canonical(e) && 0 <= i < 3
    ensures fresh(r) && T.Canonical(r)
    ensures T.Ints(r) == P.Add(if inverse then P.InverseNtt(S.Dot(S.Row(Polys(a),i as int,transposed),Polys(b),3)) else S.Dot(S.Row(Polys(a),i as int,transposed),Polys(b),3),T.Ints(e))
    ensures trace == RowProductTrace(i as int,transposed,inverse)
  {
    var row, rowTrace := Row(a,i,transposed);
    trace := ST.Call(1,16,3) + rowTrace;
    var product, dotTrace := Dot(row,b);
    trace := trace + ST.Call(2,19,2) + dotTrace + ST.Branch(3,inverse);
    if inverse {
      var transformed, invNttTrace := NP.InverseNtt(product);
      trace := trace + ST.Call(4,1618,1) + invNttTrace;
      var wipeTrace := WipeInts(product);
      trace := trace + ST.Call(5,2,1) + wipeTrace;
      product := transformed;
    }
    ghost var addTrace: seq<int>;
    r, addTrace := NP.Add(product,e);
    trace := trace + ST.Call(6,1622,2) + addTrace;
    var wipeTrace := WipeInts(product);
    trace := trace + ST.Call(7,2,1) + wipeTrace;
    reveal RowProductTrace();
  }
  // MatrixProduct roles: a 0, b 1, e 2, result 3.
  ghost function MatrixProductStep(transposed: bool, inverse: bool, i: int): seq<int>
  { ST.LoopCheck(5,true,i) + ST.Read(6,2,i) + ST.Call(7,20,6) + RowProductTrace(i,transposed,inverse) + ST.Write(8,3,i) }
  opaque ghost function MatrixProductUpTo(transposed: bool, inverse: bool, n: nat): seq<int>
  { if n == 0 then [] else MatrixProductUpTo(transposed,inverse,n-1) + MatrixProductStep(transposed,inverse,n-1) }
  lemma MatrixProductUpToZero(transposed: bool, inverse: bool) ensures MatrixProductUpTo(transposed,inverse,0) == [] { reveal MatrixProductUpTo(); }
  lemma MatrixProductUpToStep(transposed: bool, inverse: bool, n: nat)
    ensures MatrixProductUpTo(transposed,inverse,n+1) == MatrixProductUpTo(transposed,inverse,n) + MatrixProductStep(transposed,inverse,n)
  { reveal MatrixProductUpTo(); }
  opaque ghost function MatrixProductTrace(transposed: bool, inverse: bool): seq<int>
  { ST.Alloc(1,0) + ST.Alloc(2,3) + ST.LoopBound(3,0) + ST.LoopBound(4,3) + MatrixProductUpTo(transposed,inverse,3) + ST.LoopCheck(5,false,3) }
  method {:isolate_assertions} MatrixProduct(a: array<array<T.I>>, b: array<array<T.I>>, e: array<array<T.I>>, transposed: bool, inverse: bool) returns(r: array<array<T.I>>, ghost trace: seq<int>)
    requires Vec(a,9) && Vec(b,3) && Vec(e,3)
    ensures fresh(PolyObjects(r)) && Vec(r,3) && Distinct(r)
    ensures Polys(r) == RowProducts(Polys(a),Polys(b),Polys(e),transposed,inverse)
    ensures trace == MatrixProductTrace(transposed,inverse)
  {
    var empty := new T.I[0 as T.I];
    trace := ST.Alloc(1,0);
    r := new array<T.I>[3 as T.I](i => empty);
    trace := trace + ST.Alloc(2,3);
    ghost var model := RowProducts(Polys(a),Polys(b),Polys(e),transposed,inverse);
    trace := trace + ST.LoopBound(3,0) + ST.LoopBound(4,3);
    ghost var prefix := trace;
    MatrixProductUpToZero(transposed,inverse);
    for i: T.I := 0 to 3
      modifies r
      invariant fresh(PolyObjects(r))
      invariant forall j: int :: 0 <= j < i as int ==> T.Canonical(r[j])
      invariant forall j: int :: 0 <= j < i as int ==> T.Ints(r[j]) == model[j]
      invariant forall j,k: int :: 0 <= j < k < i as int ==> r[j] != r[k]
      invariant trace == prefix + MatrixProductUpTo(transposed,inverse,i as int)
    {
      MatrixProductUpToStep(transposed,inverse,i as int);
      ghost var rowTrace: seq<int>;
      trace := trace + ST.LoopCheck(5,true,i as int) + ST.Read(6,2,i as int) + ST.Call(7,20,6);
      r[i], rowTrace := RowProduct(a,b,e[i],i,transposed,inverse);
      trace := trace + rowTrace + ST.Write(8,3,i as int);
      assert T.Ints(r[i]) == model[i as int];
    }
    trace := trace + ST.LoopCheck(5,false,3);
    reveal MatrixProductTrace();
  }
  lemma ByteOutsidePolys(bytes: array<bv8>, words: array<array<T.I>>)
    requires bytes.Length != words.Length
    requires forall i | 0 <= i < words.Length :: bytes.Length != words[i].Length
    ensures bytes !in PolyObjects(words)
  {}
  lemma SeedOutsidePublic(bytes: array<bv8>, ek: PublicKey)
    requires bytes.Length == 64 && ek.Valid()
    ensures bytes !in ek.Repr()
  {
    ByteOutsidePolys(bytes,ek.matrix);
    ByteOutsidePolys(bytes,ek.t);
  }
  lemma PublicDisjoint(words: array<array<T.I>>, ek: PublicKey)
    requires Vec(words,3) && ek.Valid() && ek !in PolyObjects(words)
    requires PolyObjects(words) !! PolyObjects(ek.matrix)
    requires PolyObjects(words) !! PolyObjects(ek.t)
    ensures PolyObjects(words) !! ek.Repr()
  {
    ByteOutsidePolys(ek.rho,words);
    ByteOutsidePolys(ek.encoded,words);
    ByteOutsidePolys(ek.hash,words);
  }
  lemma KeyGenEquation(seed: seq<bv8>, rho: seq<bv8>, sigma: seq<bv8>, a: seq<seq<int>>, secret: seq<seq<int>>, t: seq<seq<int>>)
    requires |seed| == 64 && |rho| == 32 && |sigma| == 32
    requires J.G(seed[..32]+[3 as bv8]) == rho+sigma
    requires S.MatrixReady(rho) && a == S.Matrix(rho)
    requires secret == S.NoiseVector(sigma,0,true) && t == S.KeyT(a,sigma)
    ensures S.KeyGen(seed) == S.Success(S.SecretKey(seed,secret,S.PublicKey(a,t,rho,S.PublicBytes(t,rho),J.H(S.PublicBytes(t,rho)))))
  {}
  lemma PublicValidity(a: seq<seq<int>>, t: seq<seq<int>>, rho: seq<bv8>, encoded: seq<bv8>, hash: seq<bv8>)
    requires S.Vec(a,9) && S.Vec(t,3) && |rho| == 32
    requires S.MatrixReady(rho) && a == S.Matrix(rho)
    requires encoded == S.PublicBytes(t,rho) && hash == J.H(encoded)
    ensures S.ValidPublic(S.PublicKey(a,t,rho,encoded,hash))
  {}
  ghost function BuiltKey(seed: seq<bv8>, a: seq<seq<int>>, rho: seq<bv8>, sigma: seq<bv8>): S.SecretKey
    requires |seed| == 64 && |rho| == 32 && |sigma| == 32
    requires S.MatrixReady(rho) && a == S.Matrix(rho)
    ensures S.ValidSecret(BuiltKey(seed,a,rho,sigma))
  {
    var t := S.KeyT(a,sigma);
    var encoded := S.PublicBytes(t,rho);
    S.SecretKey(seed,S.NoiseVector(sigma,0,true),S.PublicKey(a,t,rho,encoded,J.H(encoded)))
  }
  lemma BuiltKeyEquation(seed: seq<bv8>, a: seq<seq<int>>, rho: seq<bv8>, sigma: seq<bv8>, secret: seq<seq<int>>, t: seq<seq<int>>, encoded: seq<bv8>, hash: seq<bv8>)
    requires |seed| == 64 && |rho| == 32 && |sigma| == 32
    requires S.MatrixReady(rho) && a == S.Matrix(rho)
    requires secret == S.NoiseVector(sigma,0,true) && t == S.KeyT(a,sigma)
    requires encoded == S.PublicBytes(t,rho) && hash == J.H(encoded)
    ensures S.SecretKey(seed,secret,S.PublicKey(a,t,rho,encoded,hash)) == BuiltKey(seed,a,rho,sigma)
  {}
  opaque ghost function KeyMaterialTrace(): seq<int>
  {
    ST.Call(1,15,3) + NoiseVectorTrace(true) + ST.Call(2,15,3) + NoiseVectorTrace(true)
    + ST.Call(3,21,5) + MatrixProductTrace(false,false) + ST.Call(4,3,1) + WipePolysTrace(Shape(3))
  }
  method {:isolate_assertions} KeyMaterial(a: array<array<T.I>>, sigma: array<bv8>) returns(secret: array<array<T.I>>, t: array<array<T.I>>, ghost trace: seq<int>)
    requires Vec(a,9) && sigma.Length == 32
    ensures Vec(secret,3) && Vec(t,3) && Distinct(secret) && Distinct(t)
    ensures fresh(PolyObjects(secret)+PolyObjects(t)) && PolyObjects(secret) !! PolyObjects(t)
    ensures Polys(secret) == S.NoiseVector(sigma[..],0,true) && Polys(t) == S.KeyT(Polys(a),sigma[..])
    ensures trace == KeyMaterialTrace()
  {
    ghost var secretTrace: seq<int>;
    secret, secretTrace := NoiseVector(sigma,0,true);
    trace := ST.Call(1,15,3) + secretTrace;
    ghost var secretObjects := PolyObjects(secret);
    var error, errorTrace := NoiseVector(sigma,3,true);
    trace := trace + ST.Call(2,15,3) + errorTrace;
    ghost var productTrace: seq<int>;
    t, productTrace := MatrixProduct(a,secret,error,false,false);
    trace := trace + ST.Call(3,21,5) + productTrace;
    assert Polys(t) == S.KeyT(Polys(a),sigma[..]);
    ghost var secretModel := Polys(secret);
    ghost var tModel := Polys(t);
    assert PolyObjects(error) !! (PolyObjects(a)+PolyObjects(secret)+PolyObjects(t)+{sigma});
    VecShape(error,3);
    var wipeTrace := WipePolys(error);
    trace := trace + ST.Call(4,3,1) + wipeTrace;
    assert Polys(secret) == secretModel && Polys(t) == tModel;
    assert fresh(PolyObjects(secret)) && fresh(PolyObjects(t));
    reveal KeyMaterialTrace();
  }
  opaque ghost function EncodePublicTrace(): seq<int>
  {
    ST.Call(1,14,2) + EncodeVectorTrace(12) + ST.Call(2,5,2) + JoinTrace(1152,32)
    + ST.Call(3,1,1) + WipeBytesTrace(1152) + ST.Call(4,1701,1) + H.HashTrace(1184)
  }
  method {:isolate_assertions} EncodePublic(t: array<array<T.I>>, rho: array<bv8>) returns(encoded: array<bv8>, hash: array<bv8>, ghost trace: seq<int>)
    requires Vec(t,3) && rho.Length == 32
    ensures fresh({encoded,hash}) && encoded != hash
    ensures encoded.Length == 1184 && hash.Length == 32
    ensures encoded[..] == S.PublicBytes(Polys(t),rho[..]) && hash[..] == J.H(encoded[..])
    ensures trace == EncodePublicTrace()
  {
    var prefix, prefixTrace := EncodeVector(t,12);
    trace := ST.Call(1,14,2) + prefixTrace;
    ghost var joinTrace: seq<int>;
    encoded, joinTrace := Join(prefix,rho);
    trace := trace + ST.Call(2,5,2) + joinTrace;
    ByteOutsidePolys(prefix,t);
    var wipeTrace := WipeBytes(prefix);
    trace := trace + ST.Call(3,1,1) + wipeTrace;
    ghost var hashTrace: seq<int>;
    hash, hashTrace := H.Hash(encoded);
    trace := trace + ST.Call(4,1701,1) + hashTrace;
    reveal EncodePublicTrace();
  }
  // The constructors only assign fields; their trace functions are derived
  // from their bodies by the coverage checker.
  ghost function PublicKeyInitTrace(): seq<int> { [] }
  ghost function SecretKeyInitTrace(): seq<int> { [] }
  opaque ghost function AssembleKeyTrace(): seq<int>
  { ST.Call(1,44,5) + PublicKeyInitTrace() + ST.Call(2,46,3) + SecretKeyInitTrace() }
  // Internal ownership transfer of already validated, disjoint arrays.
  method {:isolate_assertions} AssembleKey(retained: array<bv8>, secret: array<array<T.I>>, a: array<array<T.I>>, t: array<array<T.I>>, rho: array<bv8>, encoded: array<bv8>, hash: array<bv8>) returns(dk: SecretKey, ghost trace: seq<int>)
    requires retained.Length == 64 && Vec(secret,3) && Vec(a,9) && Vec(t,3)
    requires Distinct(secret) && Distinct(a) && Distinct(t)
    requires PolyObjects(secret) !! PolyObjects(a) && PolyObjects(secret) !! PolyObjects(t) && PolyObjects(a) !! PolyObjects(t)
    requires S.ValidPublic(S.PublicKey(Polys(a),Polys(t),rho[..],encoded[..],hash[..]))
    requires rho != encoded && rho != hash && encoded != hash
    ensures dk.Valid() && fresh({dk,dk.ek})
    ensures dk.Model() == old(S.SecretKey(retained[..],Polys(secret),S.PublicKey(Polys(a),Polys(t),rho[..],encoded[..],hash[..])))
    ensures dk.seed == retained && dk.s == secret && dk.ek.matrix == a && dk.ek.t == t
    ensures dk.ek.rho == rho && dk.ek.encoded == encoded && dk.ek.hash == hash
    ensures dk.Repr() == {dk,dk.ek,retained,rho,encoded,hash}+PolyObjects(secret)+PolyObjects(a)+PolyObjects(t)
    ensures trace == AssembleKeyTrace()
  {
    var ek := new PublicKey(a,t,rho,encoded,hash);
    trace := ST.Call(1,44,5) + PublicKeyInitTrace();
    assert ek !in PolyObjects(secret);
    PublicDisjoint(secret,ek);
    SeedOutsidePublic(retained,ek);
    dk := new SecretKey(retained,secret,ek);
    trace := trace + ST.Call(2,46,3) + SecretKeyInitTrace();
    reveal AssembleKeyTrace();
  }
  opaque ghost function BuildKeyTrace(): seq<int>
  {
    ST.Call(1,22,2) + KeyMaterialTrace() + ST.Call(2,23,2) + EncodePublicTrace()
    + ST.Call(3,4,3) + SliceTrace(0,64) + ST.Call(4,24,7) + AssembleKeyTrace()
  }
  // a and rho were allocated by KeyGen; the remaining key objects are fresh.
  method {:isolate_assertions} BuildKey(seed: array<bv8>, a: array<array<T.I>>, rho: array<bv8>, sigma: array<bv8>) returns(dk: SecretKey, ghost allocatedObjects: set<object>, ghost trace: seq<int>)
    requires seed.Length == 64 && rho.Length == 32 && sigma.Length == 32 && rho != sigma
    requires Vec(a,9) && Distinct(a) && S.MatrixReady(rho[..]) && Polys(a) == S.Matrix(rho[..])
    ensures dk.Valid() && dk.Model() == BuiltKey(seed[..],Polys(a),rho[..],sigma[..])
    ensures dk.ek.matrix == a && dk.ek.rho == rho
    ensures fresh(dk.Repr()-(PolyObjects(a)+{rho}))
    ensures fresh(PolyObjects(dk.s)+PolyObjects(dk.ek.t)+{dk,dk.ek,dk.seed,dk.ek.encoded,dk.ek.hash})
    ensures {seed,sigma} !! dk.Repr()
    ensures fresh(allocatedObjects) && dk.Repr() <= allocatedObjects+PolyObjects(a)+{rho}
    ensures trace == BuildKeyTrace()
  {
    ghost var borrowed: set<object> := {seed,sigma};
    assert forall obj: object | obj in borrowed :: old(allocated(obj));
    ghost var inputObjects := PolyObjects(a);
    var secret, t, materialTrace := KeyMaterial(a,sigma);
    trace := ST.Call(1,22,2) + materialTrace;
    ghost var materialObjects := PolyObjects(secret)+PolyObjects(t);
    assert fresh(materialObjects) && materialObjects !! inputObjects;
    var encoded, hash, publicTrace := EncodePublic(t,rho);
    trace := trace + ST.Call(2,23,2) + publicTrace;
    assert fresh({encoded,hash});
    var retained, sliceTrace := Slice(seed,0,64);
    trace := trace + ST.Call(3,4,3) + sliceTrace;
    assert fresh(retained);
    BuiltKeyEquation(seed[..],Polys(a),rho[..],sigma[..],Polys(secret),Polys(t),encoded[..],hash[..]);
    PublicValidity(Polys(a),Polys(t),rho[..],encoded[..],hash[..]);
    ghost var assembleTrace: seq<int>;
    dk, assembleTrace := AssembleKey(retained,secret,a,t,rho,encoded,hash);
    trace := trace + ST.Call(4,24,7) + assembleTrace;
    assert fresh({dk,dk.ek});
    ghost var created: set<object> := materialObjects;
    FreshSetUnion(created,{encoded,hash}); created := created+{encoded,hash};
    FreshSetUnion(created,{retained}); created := created+{retained};
    FreshSetUnion(created,{dk,dk.ek}); created := created+{dk,dk.ek};
    assert fresh(created);
    assert dk.Repr()-(PolyObjects(a)+{rho}) <= created;
    FreshSubset(dk.Repr()-(PolyObjects(a)+{rho}),created);
    ByteOutsidePolys(seed,a); ByteOutsidePolys(sigma,a);
    FreshDisjoint(created,borrowed);
    assert {seed,sigma} !! (PolyObjects(a)+{rho});
    assert dk.Repr() <= created+PolyObjects(a)+{rho};
    allocatedObjects := created;
    reveal BuildKeyTrace();
  }
  // Released: the matrix schedule of rho = G(d || 3)[..32]. A successful
  // KeyGen publishes rho in the encapsulation key. On the RejectionLimit path
  // no key is published, yet the trace releases the kept counts and Feed
  // patterns of matrix entries 0..f (f the first short entry) of this
  // UNPUBLISHED rho; DecapsFromSeed inherits this through KeyGen.
  ghost function KeyGenRelease(seed: seq<bv8>): seq<int>
    ensures ValidRelease(KeyGenRelease(seed))
  { if |seed| == 64 then MatrixRelease(J.G(seed[..32]+[3 as bv8])[..32]) else Shape(9) }
  ghost function KeyGenPatterns(seed: seq<bv8>): seq<seq<bool>>
    ensures ValidPatterns(KeyGenPatterns(seed))
  { if |seed| == 64 then MatrixPatterns(J.G(seed[..32]+[3 as bv8])[..32]) else ShapePatterns() }
  // Left-associated like the method's own trace updates, so the proof needs
  // no sequence reassociation.
  ghost function KeyGenPrefix(rel: seq<int>, pats: seq<seq<bool>>): seq<int>
    requires ValidRelease(rel) && ValidPatterns(pats)
  {
    ST.Branch(1,false) + ST.Call(2,4,3) + SliceTrace(0,32) + ST.Call(3,6,2) + TagTrace(32) + ST.Call(4,1702,1) + H.ExpandTrace(33)
    + ST.Call(5,4,3) + SliceTrace(0,32) + ST.Call(6,4,3) + SliceTrace(32,32)
    + ST.Call(7,1,1) + WipeBytesTrace(32) + ST.Call(8,1,1) + WipeBytesTrace(33) + ST.Call(9,1,1) + WipeBytesTrace(64)
    + ST.Call(10,12,1) + ExpandMatrixTrace(rel,pats)
  }
  opaque ghost function KeyGenTrace(length: int, rel: seq<int>, pats: seq<seq<bool>>): seq<int>
    requires ValidRelease(rel) && ValidPatterns(pats)
  {
    if length != 64 then ST.Branch(1,true)
    else if FirstRejected(rel,0) != 9 then
      KeyGenPrefix(rel,pats) + ST.Branch(11,true) + ST.Call(12,1,1) + WipeBytesTrace(32) + ST.Call(13,1,1) + WipeBytesTrace(32)
    else
      KeyGenPrefix(rel,pats) + ST.Branch(11,false) + ST.Call(14,25,4) + BuildKeyTrace() + ST.Call(15,38,1) + WipeBytePreservingKeyTrace(32)
  }
  method {:isolate_assertions} KeyGen(seed: array<bv8>) returns(r: S.Result<SecretKey>, ghost trace: seq<int>)
    ensures ModelSecret(r) == S.KeyGen(seed[..])
    ensures r.Success? ==> r.value.Valid() && fresh(r.value.Repr())
    ensures trace == KeyGenTrace(seed.Length,KeyGenRelease(seed[..]),KeyGenPatterns(seed[..]))
  {
    trace := ST.Branch(1,seed.Length != 64);
    if seed.Length != 64 { reveal KeyGenTrace(); r := S.Failure(S.InvalidSeedLength); return; }
    var d, dTrace := Slice(seed,0,32);
    trace := trace + ST.Call(2,4,3) + dTrace;
    var tagged, taggedTrace := Tag(d,3);
    trace := trace + ST.Call(3,6,2) + taggedTrace;
    var g, gTrace := H.Expand(tagged);
    trace := trace + ST.Call(4,1702,1) + gTrace;
    var rho, rhoTrace := Slice(g,0,32);
    trace := trace + ST.Call(5,4,3) + rhoTrace;
    var sigma, sigmaTrace := Slice(g,32,32);
    trace := trace + ST.Call(6,4,3) + sigmaTrace;
    ghost var sigmaModel := sigma[..];
    assert J.G(seed[..32]+[3 as bv8]) == rho[..]+sigmaModel;
    assert rho[..] == J.G(seed[..32]+[3 as bv8])[..32];
    var dWipe := WipeBytes(d);
    trace := trace + ST.Call(7,1,1) + dWipe;
    var taggedWipe := WipeBytes(tagged);
    trace := trace + ST.Call(8,1,1) + taggedWipe;
    var gWipe := WipeBytes(g);
    trace := trace + ST.Call(9,1,1) + gWipe;
    assert ZeroBytes(d) && ZeroBytes(tagged) && ZeroBytes(g);
    var expanded, expandTrace := ExpandMatrix(rho);
    MatrixReadyRelease(rho[..]);
    trace := trace + ST.Call(10,12,1) + expandTrace + ST.Branch(11,expanded.Failure?);
    if expanded.Failure? {
      assert S.KeyGen(seed[..]) == S.Failure(S.RejectionLimit);
      var rhoWipe := WipeBytes(rho);
      trace := trace + ST.Call(12,1,1) + rhoWipe;
      var sigmaWipe := WipeBytes(sigma);
      trace := trace + ST.Call(13,1,1) + sigmaWipe;
      assert ZeroBytes(rho) && ZeroBytes(sigma);
      reveal KeyGenTrace();
      r := S.Failure(S.RejectionLimit); return;
    }
    var a := expanded.value;
    ghost var transferred := PolyObjects(a)+{rho};
    assert fresh(transferred);
    var dk, created, buildTrace := BuildKey(seed,a,rho,sigma);
    trace := trace + ST.Call(14,25,4) + buildTrace;
    assert fresh(created);
    assert dk.Repr() <= created+transferred;
    FreshSetUnion(created,transferred);
    FreshSubset(dk.Repr(),created+transferred);
    assert fresh(dk.Repr());
    ghost var model := dk.Model();
    var sigmaWipe := WipeBytePreservingKey(sigma,dk);
    trace := trace + ST.Call(15,38,1) + sigmaWipe;
    assert ZeroBytes(sigma) && dk.Model() == model && dk.Valid();
    KeyGenEquation(seed[..],rho[..],sigmaModel,Polys(a),Polys(dk.s),Polys(dk.ek.t));
    assert S.Success(dk.Model()) == S.KeyGen(seed[..]);
    reveal KeyGenTrace();
    r := S.Success(dk); return;
  }
  // ---------- parsing the public encapsulation key ----------
  // Released: the first non-canonical coefficient index of part i of the PUBLIC
  // key encoding (256 when the part decodes).
  ghost function KeyPartRelease(bytes: seq<bv8>, i: int): int
    requires |bytes| == 1184 && 0 <= i < 3
    ensures 0 <= KeyPartRelease(bytes,i) <= 256
  { NC.DecodeFirstInvalid(bytes[384*i..384*(i+1)],12) }
  opaque ghost function DecodeKeyPartTrace(i: int, first: int): seq<int>
    requires 0 <= first <= 256
  {
    ST.Ops(0,0,1,0,0,0,0) + ST.Call(1,4,3) + SliceTrace(384*i,384) + ST.Call(2,1325,2) + NC.DecodeTrace(12,384,first)
    + ST.Call(3,1,1) + WipeBytesTrace(384)
  }
  method {:isolate_assertions} DecodeKeyPart(bytes: array<bv8>, i: T.I) returns(f: NC.DecodeResult, ghost trace: seq<int>)
    requires bytes.Length == 1184 && 0 <= i < 3
    ensures NC.Model(f) == C.Decode(bytes[384*(i as int)..384*((i as int)+1)],12)
    ensures f.Decoded? ==> fresh(f.words) && T.Canonical(f.words)
    ensures f.Decoded? <==> KeyPartRelease(bytes[..],i as int) == 256
    ensures trace == DecodeKeyPartTrace(i as int,KeyPartRelease(bytes[..],i as int))
  {
    var part, partTrace := Slice(bytes,384*i,384);
    trace := ST.Ops(0,0,1,0,0,0,0) + ST.Call(1,4,3) + partTrace;
    ghost var decodeTrace: seq<int>;
    f, decodeTrace := NC.Decode(part,12);
    trace := trace + ST.Call(2,1325,2) + decodeTrace;
    NC.DecodeVariantLemma(part[..],12);
    assert part[..] == bytes[..][384*(i as int)..384*((i as int)+1)];
    ghost var model := NC.Model(f);
    if f.Decoded? {
      NativeCanonical(f.words);
      assert f.words.Length == 256;
      assert part as object != f.words as object;
    }
    var wipeTrace := WipeBytes(part);
    trace := trace + ST.Call(3,1,1) + wipeTrace;
    assert NC.Model(f) == model;
    reveal DecodeKeyPartTrace();
  }
  ghost predicate KeyDecoded(bytes: seq<bv8>) {
    |bytes| == 1184 && forall j | 0 <= j < 3 :: C.Decode(bytes[384*j..384*(j+1)],12).Decoded?
  }
  ghost function CheckedWords(bytes: seq<bv8>): S.Result<seq<seq<int>>>
    requires |bytes| == 1184
  { if KeyDecoded(bytes) then S.Success(S.KeyWords(bytes)) else S.Failure(S.ModulusError) }
  // Released: the three part indices of a public key encoding (all 256 when it
  // does not have the encapsulation-key length; then nothing is decoded).
  ghost function KeyRelease(bytes: seq<bv8>): seq<int>
    ensures |KeyRelease(bytes)| == 3 && forall j | 0 <= j < 3 :: 0 <= KeyRelease(bytes)[j] <= 256
  { if |bytes| == 1184 then [KeyPartRelease(bytes,0),KeyPartRelease(bytes,1),KeyPartRelease(bytes,2)] else [256,256,256] }
  ghost predicate ValidKeyRelease(firsts: seq<int>)
  { |firsts| == 3 && forall j | 0 <= j < 3 :: 0 <= firsts[j] <= 256 }
  // The first part that does not decode (3 when all three decode).
  ghost function FirstUndecoded(firsts: seq<int>): nat
    requires ValidKeyRelease(firsts)
    ensures FirstUndecoded(firsts) <= 3
    ensures forall j | 0 <= j < FirstUndecoded(firsts) :: firsts[j] == 256
    ensures FirstUndecoded(firsts) < 3 ==> firsts[FirstUndecoded(firsts)] != 256
  { if firsts[0] != 256 then 0 else if firsts[1] != 256 then 1 else if firsts[2] != 256 then 2 else 3 }
  // ParseWords roles: bytes 0, words 1. The while guard records the
  // short-circuit Branch(3, i < 3) and the loop decision Branch(4, guard).
  ghost function ParseWordsOkStep(j: int): seq<int>
    requires 0 <= j < 3
  {
    ST.Branch(3,true) + ST.Branch(4,true) + ST.Call(5,27,2) + DecodeKeyPartTrace(j,256) + ST.Branch(6,false)
    + ST.Write(7,1,j) + ST.Ops(1,0,0,0,0,0,0)
  }
  opaque ghost function ParseWordsUpTo(n: nat): seq<int>
    requires n <= 3
  { if n == 0 then [] else ParseWordsUpTo(n-1) + ParseWordsOkStep(n-1) }
  lemma ParseWordsUpToZero() ensures ParseWordsUpTo(0) == [] { reveal ParseWordsUpTo(); }
  lemma ParseWordsUpToStep(n: nat) requires n < 3 ensures ParseWordsUpTo(n+1) == ParseWordsUpTo(n) + ParseWordsOkStep(n) { reveal ParseWordsUpTo(); }
  ghost function ParseWordsFailStep(j: int, first: int): seq<int>
    requires 0 <= first <= 256
  { ST.Branch(3,true) + ST.Branch(4,true) + ST.Call(5,27,2) + DecodeKeyPartTrace(j,first) + ST.Branch(6,true) }
  ghost function DecodedShape(k: int): seq<int>
  { seq(3,h => if h < k then 256 else 0) }
  opaque ghost function ParseWordsTrace(firsts: seq<int>): seq<int>
    requires ValidKeyRelease(firsts)
  {
    var f := FirstUndecoded(firsts);
    ST.Alloc(1,0) + ST.Alloc(2,3) + ParseWordsUpTo(f)
    + (if f < 3 then ParseWordsFailStep(f,firsts[f]) + ST.Branch(3,true) + ST.Branch(4,false)
       else ST.Branch(3,false) + ST.Branch(4,false))
    + ST.Branch(8,f < 3) + (if f < 3 then ST.Call(9,3,1) + WipePolysTrace(DecodedShape(f)) else [])
  }
  method {:isolate_assertions} ParseWords(bytes: array<bv8>) returns(r: S.Result<array<array<T.I>>>, ghost trace: seq<int>)
    requires bytes.Length == 1184
    ensures ModelMatrix(r) == CheckedWords(bytes[..])
    ensures r.Success? ==> Vec(r.value,3) && Distinct(r.value) && fresh(PolyObjects(r.value))
    ensures trace == ParseWordsTrace(KeyRelease(bytes[..]))
  {
    ghost var model := bytes[..];
    ghost var firsts := KeyRelease(model);
    var empty := new T.I[0 as T.I];
    trace := ST.Alloc(1,0);
    var t := new array<T.I>[3 as T.I](i => empty);
    trace := trace + ST.Alloc(2,3);
    var failed := false;
    var i: T.I := 0;
    ghost var prefix := trace;
    ParseWordsUpToZero();
    while i < 3 && !failed
      modifies t
      invariant 0 <= i <= 3
      invariant fresh(PolyObjects(t))
      invariant failed ==> !KeyDecoded(model)
      invariant forall j: int :: 0 <= j < i as int ==> T.Canonical(t[j])
      invariant forall j: int :: 0 <= j < i as int ==> C.Decode(model[384*j..384*(j+1)],12) == C.Decoded(T.Ints(t[j]))
      invariant forall j: int :: i as int <= j < 3 ==> t[j] == empty
      invariant forall j,k: int :: 0 <= j < k < i as int ==> t[j] != t[k]
      invariant empty.Length == 0
      invariant forall j: int :: 0 <= j < i as int ==> firsts[j] == 256
      invariant failed ==> i < 3 && firsts[i] != 256
      invariant trace == prefix + ParseWordsUpTo(i as int) + (if failed then ParseWordsFailStep(i as int,firsts[i]) else [])
      decreases 3-i, if failed then 0 else 1
    {
      trace := trace + ST.Branch(3,i < 3) + ST.Branch(4,i < 3 && !failed) + ST.Call(5,27,2);
      var f, partTrace := DecodeKeyPart(bytes,i);
      trace := trace + partTrace + ST.Branch(6,!f.Decoded?);
      if !f.Decoded? {
        assert !C.Decode(model[384*(i as int)..384*((i as int)+1)],12).Decoded?;
        failed := true;
      } else {
        ParseWordsUpToStep(i as int);
        trace := trace + ST.Write(7,1,i as int) + ST.Ops(1,0,0,0,0,0,0);
        t[i] := f.words;
        i := i+1;
      }
    }
    trace := trace + ST.Branch(3,i < 3) + ST.Branch(4,i < 3 && !failed);
    assert !failed ==> i == 3;
    if failed { FirstUndecodedIs(firsts,i as int); } else { FirstUndecodedIs(firsts,3); }
    trace := trace + ST.Branch(8,failed);
    if failed {
      assert Lengths(t) == DecodedShape(i as int);
      var wipeTrace := WipePolys(t);
      trace := trace + ST.Call(9,3,1) + wipeTrace;
      assert forall j | 0 <= j < 3 :: ZeroInts(t[j]);
      reveal ParseWordsTrace();
      r := S.Failure(S.ModulusError); return;
    }
    forall j | 0 <= j < 3
      ensures C.Decode(model[384*j..384*(j+1)],12).Decoded?
    { assert C.Decode(model[384*j..384*(j+1)],12) == C.Decoded(T.Ints(t[j])); }
    assert KeyDecoded(model);
    assert Polys(t) == S.KeyWords(model);
    reveal ParseWordsTrace();
    r := S.Success(t); return;
  }
  lemma FirstUndecodedIs(firsts: seq<int>, f: nat)
    requires ValidKeyRelease(firsts) && f <= 3
    requires forall j | 0 <= j < f :: firsts[j] == 256
    requires f < 3 ==> firsts[f] != 256
    ensures FirstUndecoded(firsts) == f
  {}
  lemma KeyDecodedRelease(bytes: seq<bv8>)
    requires |bytes| == 1184
    ensures KeyDecoded(bytes) <==> FirstUndecoded(KeyRelease(bytes)) == 3
  {
    forall j | 0 <= j < 3
      ensures C.Decode(bytes[384*j..384*(j+1)],12).Decoded? <==> KeyRelease(bytes)[j] == 256
    { NC.DecodeVariantLemma(bytes[384*j..384*(j+1)],12); }
  }
  lemma ParseEquation(bytes: seq<bv8>, rho: seq<bv8>, a: seq<seq<int>>, t: seq<seq<int>>)
    requires KeyDecoded(bytes) && rho == bytes[1152..]
    requires S.MatrixReady(rho) && a == S.Matrix(rho) && t == S.KeyWords(bytes)
    ensures S.Parse(bytes) == S.Success(S.PublicKey(a,t,rho,bytes,J.H(bytes)))
    ensures S.ValidPublic(S.PublicKey(a,t,rho,bytes,J.H(bytes)))
  { S.CheckedKeyEncoding(bytes); }
  lemma ParseMatrixFailure(bytes: seq<bv8>)
    requires KeyDecoded(bytes) && !S.MatrixReady(bytes[1152..])
    ensures S.Parse(bytes) == S.Failure(S.RejectionLimit)
  {}
  // Released: the matrix schedule of the public rho = ek[1152..].
  ghost function ParseMatrixRelease(bytes: seq<bv8>): seq<int>
    ensures ValidRelease(ParseMatrixRelease(bytes))
  { if |bytes| == 1184 then MatrixRelease(bytes[1152..]) else Shape(9) }
  ghost function ParseMatrixPatterns(bytes: seq<bv8>): seq<seq<bool>>
    ensures ValidPatterns(ParseMatrixPatterns(bytes))
  { if |bytes| == 1184 then MatrixPatterns(bytes[1152..]) else ShapePatterns() }
  ghost predicate ParseOk(length: int, firsts: seq<int>, rel: seq<int>)
    requires ValidKeyRelease(firsts) && ValidRelease(rel)
  { length == 1184 && FirstUndecoded(firsts) == 3 && FirstRejected(rel,0) == 9 }
  opaque ghost function ParseTrace(length: int, firsts: seq<int>, rel: seq<int>, pats: seq<seq<bool>>): seq<int>
    requires ValidKeyRelease(firsts) && ValidRelease(rel) && ValidPatterns(pats)
  {
    ST.Branch(1,length != 1184) +
    (if length != 1184 then [] else
      ST.Call(2,28,1) + ParseWordsTrace(firsts) + ST.Branch(3,FirstUndecoded(firsts) != 3) +
      (if FirstUndecoded(firsts) != 3 then [] else
        ST.Call(4,4,3) + SliceTrace(1152,32) + ST.Call(5,12,1) + ExpandMatrixTrace(rel,pats) + ST.Branch(6,FirstRejected(rel,0) != 9)
        + (if FirstRejected(rel,0) != 9 then ST.Call(7,3,1) + WipePolysTrace(Shape(3)) + ST.Call(8,1,1) + WipeBytesTrace(32)
           else ST.Call(9,4,3) + SliceTrace(0,1184) + ST.Call(10,1701,1) + H.HashTrace(1184) + ST.Call(11,44,5) + PublicKeyInitTrace())))
  }
  method {:isolate_assertions} Parse(bytes: array<bv8>) returns(r: S.Result<PublicKey>, ghost trace: seq<int>)
    ensures ModelPublic(r) == S.Parse(bytes[..])
    ensures r.Success? ==> r.value.Valid() && fresh(r.value.Repr())
    ensures r.Success? <==> ParseOk(bytes.Length,KeyRelease(bytes[..]),ParseMatrixRelease(bytes[..]))
    ensures trace == ParseTrace(bytes.Length,KeyRelease(bytes[..]),ParseMatrixRelease(bytes[..]),ParseMatrixPatterns(bytes[..]))
  {
    trace := ST.Branch(1,bytes.Length != 1184);
    if bytes.Length != 1184 { reveal ParseTrace(); r := S.Failure(S.InvalidKeyLength); return; }
    ghost var model := bytes[..];
    KeyDecodedRelease(model);
    var words, wordsTrace := ParseWords(bytes);
    trace := trace + ST.Call(2,28,1) + wordsTrace + ST.Branch(3,words.Failure?);
    if words.Failure? { reveal ParseTrace(); r := S.Failure(S.ModulusError); return; }
    var t := words.value;
    ghost var tObjects := PolyObjects(t);
    assert fresh(tObjects);
    assert KeyDecoded(model) && Polys(t) == S.KeyWords(model);
    var rho, rhoTrace := Slice(bytes,1152,32);
    trace := trace + ST.Call(4,4,3) + rhoTrace;
    assert rho[..] == model[1152..];
    var a, expandTrace := ExpandMatrix(rho);
    MatrixReadyRelease(rho[..]);
    trace := trace + ST.Call(5,12,1) + expandTrace + ST.Branch(6,a.Failure?);
    if a.Failure? {
      ParseMatrixFailure(model);
      VecShape(t,3);
      var tWipe := WipePolys(t);
      trace := trace + ST.Call(7,3,1) + tWipe;
      var rhoWipe := WipeBytes(rho);
      trace := trace + ST.Call(8,1,1) + rhoWipe;
      assert ZeroBytes(rho) && forall j | 0 <= j < 3 :: ZeroInts(t[j]);
      reveal ParseTrace();
      r := S.Failure(S.RejectionLimit); return;
    }
    ghost var aObjects := PolyObjects(a.value);
    assert fresh(aObjects) && aObjects !! tObjects;
    var encoded, encodedTrace := Slice(bytes,0,1184);
    trace := trace + ST.Call(9,4,3) + encodedTrace;
    var hash, hashTrace := H.Hash(bytes);
    trace := trace + ST.Call(10,1701,1) + hashTrace;
    ParseEquation(model,rho[..],Polys(a.value),Polys(t));
    var ek := new PublicKey(a.value,t,rho,encoded,hash);
    trace := trace + ST.Call(11,44,5) + PublicKeyInitTrace();
    assert ek.Model() == S.PublicKey(Polys(a.value),Polys(t),rho[..],model,J.H(model));
    ghost var created: set<object> := {ek,rho,encoded,hash}+aObjects+tObjects;
    forall obj: object | obj in created
      ensures !old(allocated(obj))
    { if obj in aObjects {} else if obj in tObjects {} else {
      assert obj == ek || obj == rho || obj == encoded || obj == hash;
    } }
    assert ek.Repr() == created;
    reveal ParseTrace();
    r := S.Success(ek); return;
  }
  // ---------- K-PKE encryption and decryption (constant traces) ----------
  opaque ghost function EncryptUTrace(): seq<int>
  {
    ST.Call(1,15,3) + NoiseVectorTrace(false) + ST.Call(2,21,5) + MatrixProductTrace(true,true)
    + ST.Call(3,14,2) + EncodeVectorTrace(10) + ST.Call(4,3,1) + WipePolysTrace(Shape(3)) + ST.Call(5,3,1) + WipePolysTrace(Shape(3))
  }
  method {:isolate_assertions} EncryptU(a: array<array<T.I>>, y: array<array<T.I>>, coins: array<bv8>) returns(c1: array<bv8>, ghost trace: seq<int>)
    requires Vec(a,9) && Vec(y,3) && coins.Length == 32
    requires Polys(y) == S.NoiseVector(coins[..],0,true)
    ensures fresh(c1) && c1.Length == 960
    ensures c1[..] == S.EncodedVector(S.U(Polys(a),coins[..]),10,3)
    ensures trace == EncryptUTrace()
  {
    ghost var model := S.EncodedVector(S.U(Polys(a),coins[..]),10,3);
    var e1, e1Trace := NoiseVector(coins,3,false);
    trace := ST.Call(1,15,3) + e1Trace;
    var u, uTrace := MatrixProduct(a,y,e1,true,true);
    trace := trace + ST.Call(2,21,5) + uTrace;
    assert Polys(u) == S.U(Polys(a),coins[..]);
    ghost var encodeTrace: seq<int>;
    c1, encodeTrace := EncodeVector(u,10);
    trace := trace + ST.Call(3,14,2) + encodeTrace;
    assert c1[..] == model;
    assert (PolyObjects(e1)+PolyObjects(u)) !! (PolyObjects(a)+PolyObjects(y)+{coins,c1});
    VecShape(e1,3); VecShape(u,3);
    var e1Wipe := WipePolys(e1);
    trace := trace + ST.Call(4,3,1) + e1Wipe;
    var uWipe := WipePolys(u);
    trace := trace + ST.Call(5,3,1) + uWipe;
    assert unchanged(old(PolyObjects(a))) && coins[..] == old(coins[..]);
    PreservePolys(a);
    assert c1[..] == model;
    reveal EncryptUTrace();
  }
  opaque ghost function EncryptVTrace(): seq<int>
  {
    ST.Call(1,9,2) + NoiseTrace() + ST.Call(2,13,2) + ExpandTrace(1) + ST.Call(3,19,2) + DotTrace()
    + ST.Call(4,1618,1) + NP.InverseNttTrace() + ST.Call(5,1622,2) + NP.AddTrace() + ST.Call(6,1622,2) + NP.AddTrace()
    + ST.Call(7,1326,2) + NC.CompressAndEncodeTrace(4)
    + ST.Call(8,2,1) + WipeIntsTrace(256) + ST.Call(9,2,1) + WipeIntsTrace(256) + ST.Call(10,2,1) + WipeIntsTrace(256)
    + ST.Call(11,2,1) + WipeIntsTrace(256) + ST.Call(12,2,1) + WipeIntsTrace(256) + ST.Call(13,2,1) + WipeIntsTrace(256)
  }
  method {:isolate_assertions} EncryptV(t: array<array<T.I>>, y: array<array<T.I>>, m: array<bv8>, coins: array<bv8>) returns(c2: array<bv8>, ghost trace: seq<int>)
    requires Vec(t,3) && Vec(y,3) && m.Length == 32 && coins.Length == 32
    requires Polys(y) == S.NoiseVector(coins[..],0,true)
    ensures fresh(c2) && c2.Length == 128
    ensures c2[..] == C.Encoded(C.CompressedWords(S.V(Polys(t),m[..],coins[..]),4),4)
    ensures trace == EncryptVTrace()
  {
    ghost var model := C.Encoded(C.CompressedWords(S.V(Polys(t),m[..],coins[..]),4),4);
    var e2, e2Trace := Noise(coins,6);
    trace := ST.Call(1,9,2) + e2Trace;
    var mu, muTrace := Expand(m,1);
    trace := trace + ST.Call(2,13,2) + muTrace;
    var product, productTrace := Dot(t,y);
    trace := trace + ST.Call(3,19,2) + productTrace;
    var inverse, invNttTrace := NP.InverseNtt(product);
    trace := trace + ST.Call(4,1618,1) + invNttTrace;
    var noisy, addTrace1 := NP.Add(inverse,e2);
    trace := trace + ST.Call(5,1622,2) + addTrace1;
    var v, addTrace2 := NP.Add(noisy,mu);
    trace := trace + ST.Call(6,1622,2) + addTrace2;
    assert T.Ints(v) == S.V(Polys(t),m[..],coins[..]);
    ghost var encodeTrace: seq<int>;
    c2, encodeTrace := NC.CompressAndEncode(v,4);
    trace := trace + ST.Call(7,1326,2) + encodeTrace;
    assert c2[..] == model;
    assert {e2,mu,product,inverse,noisy,v} !! (PolyObjects(t)+PolyObjects(y)+{m,coins,c2});
    var w1 := WipeInts(e2);
    trace := trace + ST.Call(8,2,1) + w1;
    var w2 := WipeInts(mu);
    trace := trace + ST.Call(9,2,1) + w2;
    var w3 := WipeInts(product);
    trace := trace + ST.Call(10,2,1) + w3;
    var w4 := WipeInts(inverse);
    trace := trace + ST.Call(11,2,1) + w4;
    var w5 := WipeInts(noisy);
    trace := trace + ST.Call(12,2,1) + w5;
    var w6 := WipeInts(v);
    trace := trace + ST.Call(13,2,1) + w6;
    assert unchanged(old(PolyObjects(t)));
    PreservePolys(t);
    assert c2[..] == model;
    reveal EncryptVTrace();
  }
  opaque ghost function EncryptTrace(): seq<int>
  {
    ST.Call(1,15,3) + NoiseVectorTrace(true) + ST.Call(2,30,3) + EncryptUTrace() + ST.Call(3,31,4) + EncryptVTrace()
    + ST.Call(4,5,2) + JoinTrace(960,128) + ST.Call(5,3,1) + WipePolysTrace(Shape(3))
    + ST.Call(6,1,1) + WipeBytesTrace(960) + ST.Call(7,1,1) + WipeBytesTrace(128)
  }
  method {:isolate_assertions} Encrypt(ek: PublicKey, m: array<bv8>, coins: array<bv8>) returns(ciphertext: array<bv8>, ghost trace: seq<int>)
    requires ek.Valid() && m.Length == 32 && coins.Length == 32
    ensures fresh(ciphertext) && ciphertext.Length == 1088
    ensures ciphertext[..] == S.Encrypt(ek.Model(),m[..],coins[..])
    ensures trace == EncryptTrace()
  {
    ghost var model := S.Encrypt(ek.Model(),m[..],coins[..]);
    var y, yTrace := NoiseVector(coins,0,true);
    trace := ST.Call(1,15,3) + yTrace;
    var c1, c1Trace := EncryptU(ek.matrix,y,coins);
    trace := trace + ST.Call(2,30,3) + c1Trace;
    var c2, c2Trace := EncryptV(ek.t,y,m,coins);
    trace := trace + ST.Call(3,31,4) + c2Trace;
    ghost var joinTrace: seq<int>;
    ciphertext, joinTrace := Join(c1,c2);
    trace := trace + ST.Call(4,5,2) + joinTrace;
    assert ciphertext[..] == model;
    assert (PolyObjects(y)+{c1,c2}) !! (ek.Repr()+{m,coins,ciphertext});
    ghost var repr := ek.Repr();
    assert repr == old(ek.Repr()) && unchanged(repr);
    VecShape(y,3);
    var yWipe := WipePolys(y);
    trace := trace + ST.Call(5,3,1) + yWipe;
    var c1Wipe := WipeBytes(c1);
    trace := trace + ST.Call(6,1,1) + c1Wipe;
    var c2Wipe := WipeBytes(c2);
    trace := trace + ST.Call(7,1,1) + c2Wipe;
    assert unchanged(repr);
    assert unchanged(old(ek.Repr()));
    PreservePublic(ek);
    assert ciphertext[..] == model;
    reveal EncryptTrace();
  }
  ghost function CipherU(c: seq<bv8>): seq<seq<int>>
    requires |c| == 1088
    ensures S.Vec(CipherU(c),3)
  { seq(3,i requires 0 <= i < 3 => P.Ntt(S.Expanded(c[320*i..320*(i+1)],10))) }
  opaque ghost function CipherPartTrace(i: int): seq<int>
  {
    ST.Ops(0,0,1,0,0,0,0) + ST.Call(1,4,3) + SliceTrace(320*i,320) + ST.Call(2,13,2) + ExpandTrace(10)
    + ST.Call(3,1617,1) + NP.NttTrace() + ST.Call(4,1,1) + WipeBytesTrace(320) + ST.Call(5,2,1) + WipeIntsTrace(256)
  }
  method {:isolate_assertions} CipherPart(c: array<bv8>, i: T.I) returns(r: array<T.I>, ghost trace: seq<int>)
    requires c.Length == 1088 && 0 <= i < 3
    ensures fresh(r) && T.Canonical(r) && T.Ints(r) == CipherU(c[..])[i as int]
    ensures trace == CipherPartTrace(i as int)
  {
    var part, partTrace := Slice(c,320*i,320);
    trace := ST.Ops(0,0,1,0,0,0,0) + ST.Call(1,4,3) + partTrace;
    var f, fTrace := Expand(part,10);
    trace := trace + ST.Call(2,13,2) + fTrace;
    ghost var nttTrace: seq<int>;
    r, nttTrace := NP.Ntt(f);
    trace := trace + ST.Call(3,1617,1) + nttTrace;
    assert T.Ints(r) == CipherU(c[..])[i as int];
    var partWipe := WipeBytes(part);
    trace := trace + ST.Call(4,1,1) + partWipe;
    var fWipe := WipeInts(f);
    trace := trace + ST.Call(5,2,1) + fWipe;
    reveal CipherPartTrace();
  }
  // DecodeCipherU roles: the decoded vector 0.
  ghost function DecodeCipherUStep(i: int): seq<int>
  { ST.LoopCheck(5,true,i) + ST.Call(6,33,2) + CipherPartTrace(i) + ST.Write(7,0,i) }
  opaque ghost function DecodeCipherUUpTo(n: nat): seq<int>
  { if n == 0 then [] else DecodeCipherUUpTo(n-1) + DecodeCipherUStep(n-1) }
  lemma DecodeCipherUUpToZero() ensures DecodeCipherUUpTo(0) == [] { reveal DecodeCipherUUpTo(); }
  lemma DecodeCipherUUpToStep(n: nat) ensures DecodeCipherUUpTo(n+1) == DecodeCipherUUpTo(n) + DecodeCipherUStep(n) { reveal DecodeCipherUUpTo(); }
  opaque ghost function DecodeCipherUTrace(): seq<int>
  { ST.Alloc(1,0) + ST.Alloc(2,3) + ST.LoopBound(3,0) + ST.LoopBound(4,3) + DecodeCipherUUpTo(3) + ST.LoopCheck(5,false,3) }
  method {:isolate_assertions} DecodeCipherU(c: array<bv8>) returns(u: array<array<T.I>>, ghost trace: seq<int>)
    requires c.Length == 1088
    ensures fresh(PolyObjects(u)) && Vec(u,3) && Polys(u) == CipherU(c[..])
    ensures trace == DecodeCipherUTrace()
  {
    ghost var model := CipherU(c[..]);
    var empty := new T.I[0 as T.I];
    trace := ST.Alloc(1,0);
    u := new array<T.I>[3 as T.I](i => empty);
    trace := trace + ST.Alloc(2,3);
    trace := trace + ST.LoopBound(3,0) + ST.LoopBound(4,3);
    ghost var prefix := trace;
    DecodeCipherUUpToZero();
    for i: T.I := 0 to 3
      modifies u
      invariant fresh(PolyObjects(u))
      invariant forall j: int :: 0 <= j < i as int ==> T.Canonical(u[j])
      invariant forall j: int :: 0 <= j < i as int ==> T.Ints(u[j]) == model[j]
      invariant trace == prefix + DecodeCipherUUpTo(i as int)
    {
      DecodeCipherUUpToStep(i as int);
      ghost var partTrace: seq<int>;
      trace := trace + ST.LoopCheck(5,true,i as int) + ST.Call(6,33,2);
      u[i], partTrace := CipherPart(c,i);
      trace := trace + partTrace + ST.Write(7,0,i as int);
    }
    trace := trace + ST.LoopCheck(5,false,3);
    reveal DecodeCipherUTrace();
  }
  lemma DecryptEquation(s: seq<seq<int>>, c: seq<bv8>, w: seq<int>, m: seq<bv8>)
    requires S.Vec(s,3) && |c| == 1088
    requires w == P.Sub(S.Expanded(c[960..],4),P.InverseNtt(S.Dot(s,CipherU(c),3)))
    requires m == C.Encoded(C.CompressedWords(w,1),1)
    ensures m == S.Decrypt(s,c)
  {}
  opaque ghost function DecryptMaskTrace(): seq<int>
  {
    ST.Call(1,34,1) + DecodeCipherUTrace() + ST.Call(2,19,2) + DotTrace() + ST.Call(3,1618,1) + NP.InverseNttTrace()
    + ST.Call(4,3,1) + WipePolysTrace(Shape(3)) + ST.Call(5,2,1) + WipeIntsTrace(256)
  }
  method {:isolate_assertions} DecryptMask(secret: array<array<T.I>>, ciphertext: array<bv8>) returns(mask: array<T.I>, ghost trace: seq<int>)
    requires Vec(secret,3) && ciphertext.Length == 1088
    ensures fresh(mask) && T.Canonical(mask)
    ensures T.Ints(mask) == P.InverseNtt(S.Dot(Polys(secret),CipherU(ciphertext[..]),3))
    ensures trace == DecryptMaskTrace()
  {
    ghost var model := P.InverseNtt(S.Dot(Polys(secret),CipherU(ciphertext[..]),3));
    var u, uTrace := DecodeCipherU(ciphertext);
    trace := ST.Call(1,34,1) + uTrace;
    ghost var uObjects := PolyObjects(u);
    assert fresh(uObjects);
    var product, productTrace := Dot(secret,u);
    trace := trace + ST.Call(2,19,2) + productTrace;
    ghost var invNttTrace: seq<int>;
    mask, invNttTrace := NP.InverseNtt(product);
    trace := trace + ST.Call(3,1618,1) + invNttTrace;
    assert T.Ints(mask) == model;
    assert uObjects !! (PolyObjects(secret)+{ciphertext as object,mask});
    assert product !in PolyObjects(secret) && product as object != ciphertext as object && product != mask;
    VecShape(u,3);
    var uWipe := WipePolys(u);
    trace := trace + ST.Call(4,3,1) + uWipe;
    var productWipe := WipeInts(product);
    trace := trace + ST.Call(5,2,1) + productWipe;
    assert T.Ints(mask) == model;
    reveal DecryptMaskTrace();
  }
  opaque ghost function DecryptTrace(): seq<int>
  {
    ST.Call(1,35,2) + DecryptMaskTrace() + ST.Call(2,4,3) + SliceTrace(960,128) + ST.Call(3,13,2) + ExpandTrace(4)
    + ST.Call(4,1623,2) + NP.SubTrace() + ST.Call(5,1326,2) + NC.CompressAndEncodeTrace(1)
    + ST.Call(6,2,1) + WipeIntsTrace(256) + ST.Call(7,1,1) + WipeBytesTrace(128)
    + ST.Call(8,2,1) + WipeIntsTrace(256) + ST.Call(9,2,1) + WipeIntsTrace(256)
  }
  method {:isolate_assertions} Decrypt(secret: array<array<T.I>>, ciphertext: array<bv8>) returns(m: array<bv8>, ghost trace: seq<int>)
    requires Vec(secret,3) && ciphertext.Length == 1088
    ensures fresh(m) && m.Length == 32 && m[..] == S.Decrypt(Polys(secret),ciphertext[..])
    ensures trace == DecryptTrace()
  {
    ghost var model := S.Decrypt(Polys(secret),ciphertext[..]);
    ghost var sModel := Polys(secret);
    ghost var cModel := ciphertext[..];
    var mask, maskTrace := DecryptMask(secret,ciphertext);
    trace := ST.Call(1,35,2) + maskTrace;
    var last, lastTrace := Slice(ciphertext,960,128);
    trace := trace + ST.Call(2,4,3) + lastTrace;
    assert last[..] == cModel[960..];
    var v, vTrace := Expand(last,4);
    trace := trace + ST.Call(3,13,2) + vTrace;
    var w, subTrace := NP.Sub(v,mask);
    trace := trace + ST.Call(4,1623,2) + subTrace;
    ghost var encodeTrace: seq<int>;
    m, encodeTrace := NC.CompressAndEncode(w,1);
    trace := trace + ST.Call(5,1326,2) + encodeTrace;
    assert T.Ints(w) == P.Sub(S.Expanded(cModel[960..],4),P.InverseNtt(S.Dot(sModel,CipherU(cModel),3)));
    DecryptEquation(sModel,cModel,T.Ints(w),m[..]);
    assert m[..] == model;
    assert {mask as object,last,v,w} !! (PolyObjects(secret)+{ciphertext,m});
    var maskWipe := WipeInts(mask);
    trace := trace + ST.Call(6,2,1) + maskWipe;
    var lastWipe := WipeBytes(last);
    trace := trace + ST.Call(7,1,1) + lastWipe;
    var vWipe := WipeInts(v);
    trace := trace + ST.Call(8,2,1) + vWipe;
    var wWipe := WipeInts(w);
    trace := trace + ST.Call(9,2,1) + wWipe;
    assert m[..] == model;
    reveal DecryptTrace();
  }
  lemma EncapsEquation(bytes: seq<bv8>, m: seq<bv8>, ek: S.PublicKey, g: seq<bv8>, key: seq<bv8>, ciphertext: seq<bv8>)
    requires S.Parse(bytes) == S.Success(ek) && |m| == 32
    requires g == J.G(m+ek.hash) && key == g[..32]
    requires ciphertext == S.Encrypt(ek,m,g[32..])
    ensures S.Success(S.Encapsulation(key,ciphertext)) == S.Encaps(bytes,m)
  {}
  lemma DecapsSelection(dk: S.SecretKey, c: seq<bv8>, m: seq<bv8>, g: seq<bv8>, fallback: seq<bv8>, expected: seq<bv8>)
    requires S.ValidSecret(dk) && |c| == 1088
    requires m == S.Decrypt(dk.s,c) && g == J.G(m+dk.ek.hash)
    requires fallback == SX.Xof(136,dk.seed[32..]+c,32)
    requires expected == S.Encrypt(dk.ek,m,g[32..])
    ensures S.Success(if c == expected then g[..32] else fallback) == S.Decaps(dk,c)
  { DecapsEquation(dk,c,m,g,fallback,expected,if c == expected then g[..32] else fallback); }
  lemma DecapsEquation(dk: S.SecretKey, c: seq<bv8>, m: seq<bv8>, g: seq<bv8>, fallback: seq<bv8>, expected: seq<bv8>, key: seq<bv8>)
    requires S.ValidSecret(dk) && |c| == 1088
    requires m == S.Decrypt(dk.s,c) && g == J.G(m+dk.ek.hash)
    requires fallback == SX.Xof(136,dk.seed[32..]+c,32)
    requires expected == S.Encrypt(dk.ek,m,g[32..])
    requires key == (if c == expected then g[..32] else fallback)
    ensures S.Success(key) == S.Decaps(dk,c)
  {}
  // Left-associated like the method's own trace updates, so the proof needs
  // no sequence reassociation.
  ghost function EncapsPrefix(length: int, firsts: seq<int>, rel: seq<int>, pats: seq<seq<bool>>, failed: bool): seq<int>
    requires ValidKeyRelease(firsts) && ValidRelease(rel) && ValidPatterns(pats)
  { ST.Call(1,29,1) + ParseTrace(length,firsts,rel,pats) + ST.Branch(2,failed) }
  opaque ghost function EncapsTrace(length: int, mLength: int, firsts: seq<int>, rel: seq<int>, pats: seq<seq<bool>>): seq<int>
    requires ValidKeyRelease(firsts) && ValidRelease(rel) && ValidPatterns(pats)
  {
    if !ParseOk(length,firsts,rel) then EncapsPrefix(length,firsts,rel,pats,true)
    else if mLength != 32 then
      EncapsPrefix(length,firsts,rel,pats,false) + ST.Branch(3,true) + ST.Call(4,45,0) + PublicKeyDestroyTrace()
    else
      EncapsPrefix(length,firsts,rel,pats,false) + ST.Branch(3,false)
      + ST.Call(5,5,2) + JoinTrace(32,32) + ST.Call(6,1702,1) + H.ExpandTrace(64) + ST.Call(7,4,3) + SliceTrace(32,32)
      + ST.Call(8,32,3) + EncryptTrace() + ST.Call(9,4,3) + SliceTrace(0,32)
      + ST.Call(10,45,0) + PublicKeyDestroyTrace()
      + ST.Call(11,1,1) + WipeBytesTrace(64) + ST.Call(12,1,1) + WipeBytesTrace(64) + ST.Call(13,1,1) + WipeBytesTrace(32)
  }
  method {:isolate_assertions} Encaps(bytes: array<bv8>, m: array<bv8>) returns(r: S.Result<Encapsulation>, ghost trace: seq<int>)
    ensures ModelEncapsulation(r) == S.Encaps(bytes[..],m[..])
    ensures r.Success? ==> fresh(r.value.key) && fresh(r.value.ciphertext)
    ensures r.Success? ==> r.value.key.Length == 32 && r.value.ciphertext.Length == 1088 && r.value.key != r.value.ciphertext
    ensures trace == EncapsTrace(bytes.Length,m.Length,KeyRelease(bytes[..]),ParseMatrixRelease(bytes[..]),ParseMatrixPatterns(bytes[..]))
  {
    hide ST.Call, ST.Branch, S.Encrypt, S.Encaps;
    ghost var specification := S.Encaps(bytes[..],m[..]);
    var parsed, parseTrace := Parse(bytes);
    trace := ST.Call(1,29,1) + parseTrace + ST.Branch(2,parsed.Failure?);
    if parsed.Failure? {
      reveal S.Encaps;
      assert specification == S.Failure(parsed.reason);
      reveal EncapsTrace();
      r := S.Failure(parsed.reason); return;
    }
    var ek := parsed.value;
    ghost var parsedModel := ek.Model();
    ghost var bytesModel := bytes[..];
    ghost var ekRepr := ek.Repr();
    assert S.Parse(bytesModel) == S.Success(parsedModel);
    assert ekRepr !! {bytes,m};
    trace := trace + ST.Branch(3,m.Length != 32);
    if m.Length != 32 {
      reveal S.Encaps;
      assert specification == S.Failure(S.InvalidMessageLength);
      var destroyTrace := ek.Destroy();
      trace := trace + ST.Call(4,45,0) + destroyTrace;
      reveal EncapsTrace();
      r := S.Failure(S.InvalidMessageLength); return;
    }
    var input, inputTrace := Join(m,ek.hash);
    trace := trace + ST.Call(5,5,2) + inputTrace;
    var g, gTrace := H.Expand(input);
    trace := trace + ST.Call(6,1702,1) + gTrace;
    var coins, coinsTrace := Slice(g,32,32);
    trace := trace + ST.Call(7,4,3) + coinsTrace;
    assert coins[..] == g[32..64];
    assert g.Length == 64 && g[32..64] == g[32..];
    assert coins[..] == g[32..];
    ghost var ekModel := ek.Model();
    ghost var mModel := m[..];
    ghost var coinsModel := coins[..];
    var ciphertext, encryptTrace := Encrypt(ek,m,coins);
    trace := trace + ST.Call(8,32,3) + encryptTrace;
    assert ciphertext[..] == S.Encrypt(ekModel,mModel,coinsModel);
    assert ek.Model() == ekModel && m[..] == mModel && g[32..] == coinsModel;
    var key, keyTrace := Slice(g,0,32);
    trace := trace + ST.Call(9,4,3) + keyTrace;
    assert ciphertext[..] == S.Encrypt(ek.Model(),m[..],g[32..]);
    assert bytes[..] == bytesModel && ek.Model() == parsedModel;
    EncapsEquation(bytes[..],m[..],ek.Model(),g[..],key[..],ciphertext[..]);
    assert S.Success(S.Encapsulation(key[..],ciphertext[..])) == S.Encaps(bytes[..],m[..]);
    r := S.Success(Encapsulation(key,ciphertext));
    assert ModelEncapsulation(r) == specification;
    ghost var outputModel := ModelEncapsulation(r);
    assert ek.Repr() == ekRepr && fresh(key) && fresh(ciphertext);
    assert ek.Repr() !! {bytes,m,key,ciphertext};
    var destroyTrace := ek.Destroy();
    trace := trace + ST.Call(10,45,0) + destroyTrace;
    var inputWipe := WipeBytes(input);
    trace := trace + ST.Call(11,1,1) + inputWipe;
    var gWipe := WipeBytes(g);
    trace := trace + ST.Call(12,1,1) + gWipe;
    var coinsWipe := WipeBytes(coins);
    trace := trace + ST.Call(13,1,1) + coinsWipe;
    assert ModelEncapsulation(r) == outputModel;
    assert specification == S.Encaps(bytes[..],m[..]);
    reveal EncapsTrace();
  }
  lemma CollectedBuffers(a: object, b: object, c: object, d: object, e: object, f: object, g: object, h: object, i: object)
    ensures {a}+{b}+{c}+{d}+{e}+{f}+{g}+{h}+{i} == {a,b,c,d,e,f,g,h,i}
  {}
  lemma AllocatedSet(a: set<object>)
    ensures forall obj: object | obj in a :: allocated(obj)
  {}
  twostate lemma FreshDisjoint(new created: set<object>, new prior: set<object>)
    requires fresh(created)
    requires forall obj: object | obj in prior :: old(allocated(obj))
    ensures created !! prior
  {}
  twostate lemma FreshSubset(new a: set<object>, new b: set<object>)
    requires a <= b && fresh(b)
    ensures fresh(a)
  {}
  twostate lemma FreshSetUnion(new a: set<object>, new b: set<object>)
    requires fresh(a) && fresh(b)
    ensures fresh(a+b)
  {}
  twostate lemma PreservePublic(ek: PublicKey)
    requires old(ek.Valid()) && unchanged(old(ek.Repr()))
    ensures ek.Valid() && ek.Model() == old(ek.Model()) && ek.Repr() == old(ek.Repr())
  {
    PreservePolys(ek.matrix); PreservePolys(ek.t);
    assert ek.rho[..] == old(ek.rho[..]);
    assert ek.encoded[..] == old(ek.encoded[..]);
    assert ek.hash[..] == old(ek.hash[..]);
  }
  twostate lemma PreservePolys(a: array<array<T.I>>)
    requires unchanged(old(PolyObjects(a)))
    ensures Polys(a) == old(Polys(a))
    ensures PolyObjects(a) == old(PolyObjects(a))
  {
    assert a[..] == old(a[..]);
    forall i | 0 <= i < a.Length
      ensures Polys(a)[i] == old(Polys(a))[i]
    {
      assert a[i] == old(a[i]);
      assert a[i][..] == old(a[i][..]);
      assert T.Ints(a[i]) == old(T.Ints(a[i]));
    }
  }
  twostate lemma PreserveSecret(dk: SecretKey)
    requires old(dk.Valid()) && unchanged(old(dk.Repr()))
    ensures dk.Valid() && dk.Model() == old(dk.Model()) && dk.Repr() == old(dk.Repr())
  {
    PreservePolys(dk.s); PreservePolys(dk.ek.matrix); PreservePolys(dk.ek.t);
    assert dk.seed[..] == old(dk.seed[..]);
    assert dk.ek.rho[..] == old(dk.ek.rho[..]);
    assert dk.ek.encoded[..] == old(dk.ek.encoded[..]);
    assert dk.ek.hash[..] == old(dk.ek.hash[..]);
    assert dk.ek.Model() == old(dk.ek.Model());
    assert dk.Model() == old(dk.Model());
  }
  opaque ghost function WipeBytePreservingKeyTrace(length: nat): seq<int>
  { ST.Call(1,1,1) + WipeBytesTrace(length) }
  method {:isolate_assertions} WipeBytePreservingKey(a: array<bv8>, ghost dk: SecretKey) returns(ghost trace: seq<int>)
    requires T.JavaLength(a.Length) && dk.Valid() && a !in dk.Repr()
    modifies a
    ensures ZeroBytes(a) && dk.Valid() && dk.Model() == old(dk.Model()) && dk.Repr() == old(dk.Repr())
    ensures trace == WipeBytePreservingKeyTrace(a.Length)
  {
    var wipeTrace := WipeBytes(a);
    trace := ST.Call(1,1,1) + wipeTrace;
    assert unchanged(old(dk.Repr()));
    PreserveSecret(dk);
    reveal WipeBytePreservingKeyTrace();
  }
  opaque ghost function WipeDecapsBuffersTrace(m: nat, input: nat, g: nat, z: nat, rejectionInput: nat, fallback: nat, coins: nat, expected: nat, candidate: nat): seq<int>
  {
    ST.Call(1,1,1) + WipeBytesTrace(m) + ST.Call(2,1,1) + WipeBytesTrace(input) + ST.Call(3,1,1) + WipeBytesTrace(g)
    + ST.Call(4,1,1) + WipeBytesTrace(z) + ST.Call(5,1,1) + WipeBytesTrace(rejectionInput) + ST.Call(6,1,1) + WipeBytesTrace(fallback)
    + ST.Call(7,1,1) + WipeBytesTrace(coins) + ST.Call(8,1,1) + WipeBytesTrace(expected) + ST.Call(9,1,1) + WipeBytesTrace(candidate)
  }
  method {:isolate_assertions} WipeDecapsBuffers(m: array<bv8>, input: array<bv8>, g: array<bv8>, z: array<bv8>, rejectionInput: array<bv8>, fallback: array<bv8>, coins: array<bv8>, expected: array<bv8>, candidate: array<bv8>, ghost dk: SecretKey) returns(ghost trace: seq<int>)
    requires T.JavaLength(m.Length) && T.JavaLength(input.Length) && T.JavaLength(g.Length)
    requires T.JavaLength(z.Length) && T.JavaLength(rejectionInput.Length) && T.JavaLength(fallback.Length)
    requires T.JavaLength(coins.Length) && T.JavaLength(expected.Length) && T.JavaLength(candidate.Length)
    requires dk.Valid() && {m,input,g,z,rejectionInput,fallback,coins,expected,candidate} !! dk.Repr()
    modifies m,input,g,z,rejectionInput,fallback,coins,expected,candidate
    ensures dk.Valid() && dk.Model() == old(dk.Model())
    ensures ZeroBytes(m) && ZeroBytes(input) && ZeroBytes(g) && ZeroBytes(z) && ZeroBytes(rejectionInput)
    ensures ZeroBytes(fallback) && ZeroBytes(coins) && ZeroBytes(expected) && ZeroBytes(candidate)
    ensures trace == WipeDecapsBuffersTrace(m.Length,input.Length,g.Length,z.Length,rejectionInput.Length,fallback.Length,coins.Length,expected.Length,candidate.Length)
  {
    var w1 := WipeBytes(m);
    trace := ST.Call(1,1,1) + w1;
    var w2 := WipeBytes(input);
    trace := trace + ST.Call(2,1,1) + w2;
    var w3 := WipeBytes(g);
    trace := trace + ST.Call(3,1,1) + w3;
    var w4 := WipeBytes(z);
    trace := trace + ST.Call(4,1,1) + w4;
    var w5 := WipeBytes(rejectionInput);
    trace := trace + ST.Call(5,1,1) + w5;
    var w6 := WipeBytes(fallback);
    trace := trace + ST.Call(6,1,1) + w6;
    var w7 := WipeBytes(coins);
    trace := trace + ST.Call(7,1,1) + w7;
    var w8 := WipeBytes(expected);
    trace := trace + ST.Call(8,1,1) + w8;
    var w9 := WipeBytes(candidate);
    trace := trace + ST.Call(9,1,1) + w9;
    assert unchanged(old(dk.Repr()));
    PreserveSecret(dk);
    reveal WipeDecapsBuffersTrace();
  }
  // The trace is a function of the ciphertext length only: the decrypted
  // message, the re-encryption, the match bit and the selected key are hidden.
  opaque ghost function DecapsTrace(length: int): seq<int>
  {
    if length != 1088 then ST.Branch(1,true) else
      ST.Branch(1,false) + ST.Call(2,36,2) + DecryptTrace() + ST.Call(3,5,2) + JoinTrace(32,32) + ST.Call(4,1702,1) + H.ExpandTrace(64)
      + ST.Call(5,4,3) + SliceTrace(32,32) + ST.Call(6,5,2) + JoinTrace(32,1088) + ST.Call(7,1112,3) + X.XofTrace(136,1120,32)
      + ST.Call(8,4,3) + SliceTrace(32,32) + ST.Call(9,32,3) + EncryptTrace() + ST.Call(10,4,3) + SliceTrace(0,32)
      + ST.Call(11,7,4) + SelectTrace() + ST.Call(12,39,9) + WipeDecapsBuffersTrace(32,64,64,32,1120,32,32,1088,32)
  }
  method {:isolate_assertions} Decaps(dk: SecretKey, ciphertext: array<bv8>) returns(r: S.Result<array<bv8>>, ghost trace: seq<int>)
    requires dk.Valid()
    ensures ModelBytes(r) == S.Decaps(dk.Model(),ciphertext[..])
    ensures r.Success? ==> fresh(r.value) && r.value.Length == 32
    ensures trace == DecapsTrace(ciphertext.Length)
  {
    hide ST.Call, ST.Branch, S.Encrypt, S.Decrypt, S.Decaps, SX.Xof;
    ghost var dkModel := dk.Model();
    ghost var cipherModel := ciphertext[..];
    ghost var borrowed := dk.Repr()+{ciphertext};
    assert forall obj: object | obj in borrowed :: old(allocated(obj));
    assert S.ValidSecret(dkModel);
    ghost var specification := S.Decaps(dkModel,cipherModel);
    trace := ST.Branch(1,ciphertext.Length != 1088);
    if ciphertext.Length != 1088 {
      reveal DecapsTrace(); reveal S.Decaps;
      assert S.Decaps(dk.Model(),ciphertext[..]) == S.Failure(S.InvalidCiphertextLength);
      r := S.Failure(S.InvalidCiphertextLength); return;
    }
    var m, mTrace := Decrypt(dk.s,ciphertext);
    trace := trace + ST.Call(2,36,2) + mTrace;
    assert fresh(m);
    ghost var mModel := m[..];
    assert mModel == S.Decrypt(dkModel.s,cipherModel);
    ghost var discarded: set<object> := {m};
    var input, inputTrace := Join(m,dk.ek.hash);
    trace := trace + ST.Call(3,5,2) + inputTrace;
    assert fresh(input);
    FreshSetUnion(discarded,{input});
    discarded := discarded+{input};
    var g, gTrace := H.Expand(input);
    trace := trace + ST.Call(4,1702,1) + gTrace;
    assert fresh(g);
    ghost var gModel := g[..];
    assert gModel == J.G(mModel+dkModel.ek.hash);
    FreshSetUnion(discarded,{g});
    discarded := discarded+{g};
    var z, zTrace := Slice(dk.seed,32,32);
    trace := trace + ST.Call(5,4,3) + zTrace;
    assert fresh(z);
    FreshSetUnion(discarded,{z});
    discarded := discarded+{z};
    assert z[..] == dk.seed[32..64];
    assert dk.seed.Length == 64 && dk.seed[32..64] == dk.seed[32..];
    var rejectionInput, rejectionTrace := Join(z,ciphertext);
    trace := trace + ST.Call(6,5,2) + rejectionTrace;
    assert fresh(rejectionInput);
    FreshSetUnion(discarded,{rejectionInput});
    discarded := discarded+{rejectionInput};
    assert rejectionInput[..] == dk.seed[32..]+ciphertext[..];
    var fallback, fallbackTrace := X.Xof(136,rejectionInput,32);
    trace := trace + ST.Call(7,1112,3) + fallbackTrace;
    assert fresh(fallback);
    FreshSetUnion(discarded,{fallback});
    discarded := discarded+{fallback};
    assert fallback[..] == SX.Xof(136,dk.seed[32..]+ciphertext[..],32);
    ghost var fallbackModel := fallback[..];
    assert fallbackModel == SX.Xof(136,dkModel.seed[32..]+cipherModel,32);
    var coins, coinsTrace := Slice(g,32,32);
    trace := trace + ST.Call(8,4,3) + coinsTrace;
    assert fresh(coins);
    FreshSetUnion(discarded,{coins});
    discarded := discarded+{coins};
    assert coins[..] == g[32..64];
    assert g.Length == 64 && g[32..64] == g[32..];
    assert coins[..] == g[32..];
    ghost var plainModel := m[..];
    ghost var coinsModel := coins[..];
    var expected, expectedTrace := Encrypt(dk.ek,m,coins);
    trace := trace + ST.Call(9,32,3) + expectedTrace;
    assert fresh(expected);
    FreshSetUnion(discarded,{expected});
    discarded := discarded+{expected};
    assert expected[..] == S.Encrypt(dkModel.ek,plainModel,coinsModel);
    assert dk.Model() == dkModel && m[..] == plainModel && g[32..] == coinsModel;
    ghost var expectedModel := expected[..];
    assert plainModel == mModel && coinsModel == gModel[32..];
    assert expectedModel == S.Encrypt(dkModel.ek,mModel,gModel[32..]);
    DecapsSelection(dkModel,cipherModel,mModel,gModel,fallbackModel,expectedModel);
    var candidate, candidateTrace := Slice(g,0,32);
    trace := trace + ST.Call(10,4,3) + candidateTrace;
    assert fresh(candidate);
    assert candidate[..] == gModel[..32];
    FreshSetUnion(discarded,{candidate});
    discarded := discarded+{candidate};
    CollectedBuffers(m,input,g,z,rejectionInput,fallback,coins,expected,candidate);
    assert discarded == {m,input,g,z,rejectionInput,fallback,coins,expected,candidate};
    assert fresh(discarded);
    forall obj: object | obj in borrowed
      ensures obj !in discarded
    { assert old(allocated(obj)); }
    assert discarded !! borrowed;
    AllocatedSet(discarded);
    assert ciphertext[..] == cipherModel && expected[..] == expectedModel && fallback[..] == fallbackModel;
    label BeforeSelection:
    var key, selectTrace := Select(ciphertext,expected,candidate,fallback);
    trace := trace + ST.Call(11,7,4) + selectTrace;
    assert !old@BeforeSelection(allocated(key));
    assert forall obj: object | obj in discarded :: old@BeforeSelection(allocated(obj));
    assert fresh(key) && key !in discarded;
    assert key[..] == (if cipherModel == expectedModel then gModel[..32] else fallbackModel);
    assert S.Success(key[..]) == S.Decaps(dk.Model(),ciphertext[..]);
    r := S.Success(key);
    assert ModelBytes(r) == specification;
    ghost var outputModel := ModelBytes(r);
    assert unchanged(old(dk.Repr()));
    PreserveSecret(dk);
    assert dk.Model() == dkModel && borrowed == dk.Repr()+{ciphertext};
    assert {m,input,g,z,rejectionInput,fallback,coins,expected,candidate} !! dk.Repr();
    var wipeTrace := WipeDecapsBuffers(m,input,g,z,rejectionInput,fallback,coins,expected,candidate,dk);
    trace := trace + ST.Call(12,39,9) + wipeTrace;
    assert ModelBytes(r) == outputModel;
    assert dk.Model() == dkModel && ciphertext[..] == cipherModel;
    assert S.ValidSecret(dk.Model());
    assert specification == S.Decaps(dk.Model(),ciphertext[..]);
    reveal DecapsTrace();
  }
  opaque ghost function DecapsAndDestroyTrace(): seq<int>
  { ST.Call(1,40,2) + DecapsTrace(1088) + ST.Call(2,47,0) + SecretKeyDestroyTrace() }
  method {:isolate_assertions} DecapsAndDestroy(dk: SecretKey, ciphertext: array<bv8>) returns(r: S.Result<array<bv8>>, ghost trace: seq<int>)
    requires dk.Valid() && ciphertext.Length == 1088 && ciphertext !in dk.Repr()
    modifies dk.Repr()
    ensures ModelBytes(r) == old(S.Decaps(dk.Model(),ciphertext[..]))
    ensures r.Success? && fresh(r.value) && r.value.Length == 32
    ensures dk.destroyed && ZeroBytes(dk.seed) && dk.ek.destroyed
    ensures trace == DecapsAndDestroyTrace()
  {
    ghost var prior := dk.Repr();
    assert forall obj: object | obj in prior :: old(allocated(obj));
    ghost var decapsTrace: seq<int>;
    r, decapsTrace := Decaps(dk,ciphertext);
    trace := ST.Call(1,40,2) + decapsTrace;
    assert r.Success?;
    FreshDisjoint({r.value},prior);
    assert dk.Repr() == prior;
    ghost var resultModel := ModelBytes(r);
    var destroyTrace := dk.Destroy();
    trace := trace + ST.Call(2,47,0) + destroyTrace;
    assert ModelBytes(r) == resultModel;
    reveal DecapsAndDestroyTrace();
  }
  opaque ghost function DecapsFromSeedTrace(length: int, seedLength: int, rel: seq<int>, pats: seq<seq<bool>>): seq<int>
    requires ValidRelease(rel) && ValidPatterns(pats)
  {
    if length != 1088 then ST.Branch(1,true)
    else if seedLength != 64 || FirstRejected(rel,0) != 9 then
      ST.Branch(1,false) + ST.Call(2,26,1) + KeyGenTrace(seedLength,rel,pats) + ST.Branch(3,true)
    else
      ST.Branch(1,false) + ST.Call(2,26,1) + KeyGenTrace(seedLength,rel,pats) + ST.Branch(3,false) + ST.Call(4,41,2) + DecapsAndDestroyTrace()
  }
  method {:isolate_assertions} DecapsFromSeed(seed: array<bv8>, ciphertext: array<bv8>) returns(r: S.Result<array<bv8>>, ghost trace: seq<int>)
    ensures ModelBytes(r) == S.DecapsFromSeed(seed[..],ciphertext[..])
    ensures r.Success? ==> fresh(r.value) && r.value.Length == 32
    ensures trace == DecapsFromSeedTrace(ciphertext.Length,seed.Length,KeyGenRelease(seed[..]),KeyGenPatterns(seed[..]))
  {
    trace := ST.Branch(1,ciphertext.Length != 1088);
    if ciphertext.Length != 1088 { reveal DecapsFromSeedTrace(); r := S.Failure(S.InvalidCiphertextLength); return; }
    var generated, keyGenTrace := KeyGen(seed);
    KeyGenOutcome(seed[..]);
    trace := trace + ST.Call(2,26,1) + keyGenTrace + ST.Branch(3,generated.Failure?);
    if generated.Failure? { reveal DecapsFromSeedTrace(); r := S.Failure(generated.reason); return; }
    var dk := generated.value;
    ghost var model := dk.Model();
    FreshDisjoint(dk.Repr(),{ciphertext});
    assert S.DecapsFromSeed(seed[..],ciphertext[..]) == S.Decaps(model,ciphertext[..]);
    ghost var destroyTrace: seq<int>;
    r, destroyTrace := DecapsAndDestroy(dk,ciphertext);
    trace := trace + ST.Call(4,41,2) + destroyTrace;
    reveal DecapsFromSeedTrace();
  }
  // KeyGen fails exactly on a wrong seed length or a rejected matrix entry.
  lemma KeyGenOutcome(seed: seq<bv8>)
    ensures S.KeyGen(seed).Failure? <==> (|seed| != 64 || FirstRejected(KeyGenRelease(seed),0) != 9)
  {
    if |seed| == 64 { MatrixReadyRelease(J.G(seed[..32]+[3 as bv8])[..32]); }
  }
  opaque ghost function SerializeSecretTrace(): seq<int>
  {
    ST.Call(1,14,2) + EncodeVectorTrace(12) + ST.Call(2,4,3) + SliceTrace(32,32) + ST.Alloc(3,2400)
    + ST.Call(4,8,3) + CopyIntoTrace(1152,0) + ST.Call(5,8,3) + CopyIntoTrace(1184,1152)
    + ST.Call(6,8,3) + CopyIntoTrace(32,2336) + ST.Call(7,8,3) + CopyIntoTrace(32,2368)
    + ST.Call(8,1,1) + WipeBytesTrace(1152) + ST.Call(9,1,1) + WipeBytesTrace(32)
  }
  method {:isolate_assertions} SerializeSecret(dk: SecretKey) returns(r: array<bv8>, ghost trace: seq<int>)
    requires dk.Valid()
    ensures fresh(r) && r.Length == 2400 && r[..] == S.SerializedSecret(dk.Model())
    ensures trace == SerializeSecretTrace()
  {
    ghost var model := dk.Model();
    var secret, secretTrace := EncodeVector(dk.s,12);
    trace := ST.Call(1,14,2) + secretTrace;
    assert secret[..] == S.EncodedVector(model.s,12,3);
    var z, zTrace := Slice(dk.seed,32,32);
    trace := trace + ST.Call(2,4,3) + zTrace;
    assert z[..] == model.seed[32..];
    r := new bv8[2400 as T.I];
    trace := trace + ST.Alloc(3,2400);
    var c1 := CopyInto(secret,r,0);
    trace := trace + ST.Call(4,8,3) + c1;
    var c2 := CopyInto(dk.ek.encoded,r,1152);
    trace := trace + ST.Call(5,8,3) + c2;
    var c3 := CopyInto(dk.ek.hash,r,2336);
    trace := trace + ST.Call(6,8,3) + c3;
    var c4 := CopyInto(z,r,2368);
    trace := trace + ST.Call(7,8,3) + c4;
    assert unchanged(old(dk.Repr()));
    PreserveSecret(dk);
    assert r[..1152] == secret[..];
    assert r[1152..2336] == model.ek.encoded;
    assert r[2336..2368] == model.ek.hash;
    assert r[2368..] == z[..];
    assert r[..] == secret[..]+model.ek.encoded+model.ek.hash+z[..];
    assert r[..] == S.SerializedSecret(model);
    var secretWipe := WipeBytes(secret);
    trace := trace + ST.Call(8,1,1) + secretWipe;
    var zWipe := WipeBytes(z);
    trace := trace + ST.Call(9,1,1) + zWipe;
    assert unchanged(old(dk.Repr()));
    PreserveSecret(dk);
    reveal SerializeSecretTrace();
  }
}
