include "NativeTypes.dfy"
include "NativeField.dfy"
include "Codec.dfy"
include "../source/SourceTrace.dfy"

// Source observations (ghost only; the delivered Java is unchanged).
//
// Every executable method and function returns a ghost seq<int> trace of
// SourceTrace events and proves it equal to a ghost trace function of PUBLIC
// values only: widths, group/byte/word indices, shifts, bit counts, lengths and
// the result variant. Coefficient and byte contents never appear in a trace.
//
// Local call targets (Codec = 1300 + id when called from another module):
//   Wipe 1, Width 2, Pow2 3, GroupWords 4, GroupBytes 5, BytePower 6,
//   WordPower 7, Extract 8, Shift 9, PublicDiv 10, PublicMod 11, Compress 12,
//   DecompressionScale 13, Decompress 14, GroupValue 15, EncodeTenByte 16,
//   EncodeTwelveByte 17, DecodeTenWord 18, DecodeTwelveWord 19, EncodedByte 20,
//   Encode 21, ByteGroup 22, DecodedWord 23, IsCanonical 24, Decode 25,
//   CompressAndEncode 26, DecodeAndDecompress 27.
// NativeCodec makes no executable call into NativeField or NativeKeccak:
// NativeField.NativeShift24 and BarrettBounds are lemmas, so the `>> 24` and the
// Barrett steps are counted here as Ops. (Field would be 1500 + its local id.)
//
// Array roles: coefficient array 0 (the input or primary word array), byte
// array 1, second freshly allocated coefficient array 2.
//
// Evaluation order: operands before operator, left to right; adjacent Ops of one
// statement coalesce. `a || b` / `a && b` record Branch(site, a) after a's events
// (and b's events only when a does not short-circuit). Extract, PublicDiv and
// PublicMod keep their value-only signatures because NativeSampling calls them
// in expressions; the caller records Call(site,id,arity) followed by the trace
// function whose events the coverage checker derives from the callee body.
//
// DECLASSIFICATION (released information, not hidden). IsCanonical returns at
// the first coefficient outside [0,3329); its trace is therefore a function of
// FirstInvalid(coefficients), the index of that coefficient (256 when canonical).
// Decode / DecodeAndDecompress release the result variant InvalidWidth,
// InvalidLength, ModulusError or Decoded and, through IsCanonical, that same
// index when d == 12. For d in {1,4,10} every decoded word is below 1024, so
// the released index is always 256 there.
module NativeCodec {
  import T = NativeTypes
  import S = CodecSpec
  import F = NativeField
  import V = VerifiedCodec
  import A = VerifiedField
  import ST = SourceTrace
  datatype DecodeResult = InvalidWidth | InvalidLength | ModulusError | Decoded(words: array<T.I>)
  ghost function Model(r: DecodeResult): S.DecodeResult
    reads if r.Decoded? then {r.words} else {}
  {
    if r.InvalidWidth? then S.InvalidWidth else if r.InvalidLength? then S.InvalidLength
    else if r.ModulusError? then S.ModulusError else S.Decoded(T.Ints(r.words))
  }

  // ---------- public trace functions of the pure helpers ----------
  ghost function WipeStep(i: int): seq<int>
  { ST.LoopCheck(3,true,i) + ST.Write(4,0,i) }
  ghost function WipeUpTo(n: nat): seq<int>
  { if n == 0 then [] else WipeUpTo(n-1) + WipeStep(n-1) }
  // Opaque: callers use literal sizes and the recursion would be unrolled.
  opaque ghost function WipeTrace(length: nat): seq<int>
  { ST.LoopBound(1,0) + ST.LoopBound(2,length) + WipeUpTo(length) + ST.LoopCheck(3,false,length) }

  // Source-level clearing of owned temporary arrays. Physical JVM/JIT erasure
  // remains an external runtime obligation, not a timing or erasure theorem.
  // Untraced: NativeSampling calls it as a statement without outputs, so the
  // caller records Call(site,1,1) + WipeTrace(a.Length). The coverage checker
  // verifies WipeTrace, WipeUpTo and WipeStep against this very body.
  method Wipe(a: array<T.I>)
    requires T.JavaLength(a.Length)
    modifies a
    ensures forall i: int :: 0 <= i < a.Length ==> a[i] == 0
  {
    var size: T.I := a.Length as T.I;
    for i: T.I := 0 to size
      modifies a
      invariant forall j: int :: 0 <= j < i as int ==> a[j] == 0
    { a[i] := 0; }
  }

  opaque ghost function WidthTrace(d: T.I): seq<int>
  { ST.Branch(1,(d == 1)) + ST.Branch(2,((d == 1) || (d == 4))) + ST.Branch(3,(((d == 1) || (d == 4)) || (d == 10))) }
  function Width(d: T.I): bool ensures Width(d) == S.Width(d as int)
  { d == 1 || d == 4 || d == 10 || d == 12 }
  // Untraced (see Extract): the caller records Call(site,3,1) + Pow2Trace(d).
  opaque ghost function Pow2Trace(d: T.I): seq<int>
    requires 0 <= d <= 12
  { ST.Branch(1,(d == 0)) + (if (d == 0) then [] else ST.Branch(2,(d == 1)) + (if (d == 1) then [] else ST.Branch(3,(d == 2)) + (if (d == 2) then [] else ST.Branch(4,(d == 3)) + (if (d == 3) then [] else ST.Branch(5,(d == 4)) + (if (d == 4) then [] else ST.Branch(6,(d == 5)) + (if (d == 5) then [] else ST.Branch(7,(d == 6)) + (if (d == 6) then [] else ST.Branch(8,(d == 7)) + (if (d == 7) then [] else ST.Branch(9,(d == 8)) + (if (d == 8) then [] else ST.Branch(10,(d == 9)) + (if (d == 9) then [] else ST.Branch(11,(d == 10)) + (if (d == 10) then [] else ST.Branch(12,(d == 11)) + (if (d == 11) then [] else [])))))))))))) }
  opaque function Pow2(d: T.I): T.I
    requires 0 <= d <= 12
    ensures Pow2(d) as int == S.Pow2(d as int)
  {
    if d == 0 then 1 else if d == 1 then 2 else if d == 2 then 4
    else if d == 3 then 8 else if d == 4 then 16 else if d == 5 then 32
    else if d == 6 then 64 else if d == 7 then 128 else if d == 8 then 256
    else if d == 9 then 512 else if d == 10 then 1024 else if d == 11 then 2048 else 4096
  }
  opaque ghost function GroupWordsTrace(d: T.I): seq<int>
    requires Width(d)
  { ST.Branch(1,(d == 1)) + (if (d == 1) then [] else ST.Branch(2,(d == 10)) + (if (d == 10) then [] else [])) }
  function GroupWords(d: T.I): T.I
    requires Width(d)
    ensures GroupWords(d) as int == S.GroupWords(d as int)
  { if d == 1 then 8 else if d == 10 then 4 else 2 }
  opaque ghost function GroupBytesTrace(d: T.I): seq<int>
    requires Width(d)
  { ST.Branch(1,(d == 10)) + (if (d == 10) then [] else ST.Branch(2,(d == 12)) + (if (d == 12) then [] else [])) }
  function GroupBytes(d: T.I): T.I
    requires Width(d)
    ensures GroupBytes(d) as int == S.GroupBytes(d as int)
  { if d == 10 then 5 else if d == 12 then 3 else 1 }
  opaque ghost function BytePowerTrace(j: T.I): seq<int>
    requires 0 <= j <= 4
  { ST.Branch(1,(j == 0)) + (if (j == 0) then [] else ST.Branch(2,(j == 1)) + (if (j == 1) then [] else ST.Branch(3,(j == 2)) + (if (j == 2) then [] else ST.Branch(4,(j == 3)) + (if (j == 3) then [] else [])))) }
  function BytePower(j: T.I): T.L
    requires 0 <= j <= 4
    ensures BytePower(j) as int == S.BytePower(j as int)
    ensures 1 <= BytePower(j) <= 4294967296
  { if j == 0 then 1 else if j == 1 then 256 else if j == 2 then 65536 else if j == 3 then 16777216 else 4294967296 }
  opaque ghost function WordPowerTrace(d: T.I, j: T.I): seq<int>
    requires Width(d) && 0 <= j < GroupWords(d)
  { ST.Branch(1,(d == 1)) + (if (d == 1) then ST.Call(2,3,1) + Pow2Trace(j) else ST.Branch(3,(d == 4)) + (if (d == 4) then ST.Branch(4,(j == 0)) + (if (j == 0) then [] else []) else ST.Branch(5,(d == 10)) + (if (d == 10) then ST.Branch(6,(j == 0)) + (if (j == 0) then [] else ST.Branch(7,(j == 1)) + (if (j == 1) then [] else ST.Branch(8,(j == 2)) + (if (j == 2) then [] else []))) else ST.Branch(9,(j == 0)) + (if (j == 0) then [] else [])))) }
  function WordPower(d: T.I, j: T.I): T.L
    requires Width(d) && 0 <= j < GroupWords(d)
    ensures WordPower(d,j) as int == S.WordPower(d as int,j as int)
    ensures 1 <= WordPower(d,j) <= 1073741824
  {
    if d == 1 then Pow2(j) as T.L
    else if d == 4 then (if j == 0 then 1 else 16)
    else if d == 10 then (if j == 0 then 1 else if j == 1 then 1024 else if j == 2 then 1048576 else 1073741824)
    else (if j == 0 then 1 else 4096)
  }
  ghost function Power(k: int): int
    requires 0 <= k <= 32
    ensures 1 <= Power(k) <= 4294967296
  { [1,2,4,8,16,32,64,128,256,512,1024,2048,4096,8192,16384,32768,65536,131072,262144,524288,1048576,2097152,4194304,8388608,16777216,33554432,67108864,134217728,268435456,536870912,1073741824,2147483648,4294967296][k] }

  lemma {:isolate_assertions} ShiftRight(word: bv64, shift: T.I)
    requires word < 4096 && 0 <= shift <= 12
    ensures (word >> shift) as int == (word as int)/Power(shift as int)
  {
    if shift == 0 { assert (word >> 0) as int == (word as int)/1; }
    else if shift == 1 { assert (word >> 1) as int == (word as int)/2; }
    else if shift == 2 { assert (word >> 2) as int == (word as int)/4; }
    else if shift == 3 { assert (word >> 3) as int == (word as int)/8; }
    else if shift == 4 { assert (word >> 4) as int == (word as int)/16; }
    else if shift == 5 { assert (word >> 5) as int == (word as int)/32; }
    else if shift == 6 { assert (word >> 6) as int == (word as int)/64; }
    else if shift == 7 { assert (word >> 7) as int == (word as int)/128; }
    else if shift == 8 { assert (word >> 8) as int == (word as int)/256; }
    else if shift == 9 { assert (word >> 9) as int == (word as int)/512; }
    else if shift == 10 { assert (word >> 10) as int == (word as int)/1024; }
    else if shift == 11 { assert (word >> 11) as int == (word as int)/2048; }
    else if shift == 12 { assert (word >> 12) as int == (word as int)/4096; }
  }
  lemma Low1(word: bv64)
    requires word < 4096
    ensures (word & 1) as int == (word as int)%2
  {}
  lemma Low2(word: bv64)
    requires word < 4096
    ensures (word & 3) as int == (word as int)%4
  {}
  lemma Low3(word: bv64)
    requires word < 4096
    ensures (word & 7) as int == (word as int)%8
  {}
  lemma Low4(word: bv64)
    requires word < 4096
    ensures (word & 15) as int == (word as int)%16
  {}
  lemma Low5(word: bv64)
    requires word < 4096
    ensures (word & 31) as int == (word as int)%32
  {}
  lemma Low6(word: bv64)
    requires word < 4096
    ensures (word & 63) as int == (word as int)%64
  {}
  lemma Low7(word: bv64)
    requires word < 4096
    ensures (word & 127) as int == (word as int)%128
  {}
  lemma Low8(word: bv64)
    requires word < 4096
    ensures (word & 255) as int == (word as int)%256
  {}
  lemma Low9(word: bv64)
    requires word < 4096
    ensures (word & 511) as int == (word as int)%512
  {}
  lemma Low10(word: bv64)
    requires word < 4096
    ensures (word & 1023) as int == (word as int)%1024
  {}
  lemma Low11(word: bv64)
    requires word < 4096
    ensures (word & 2047) as int == (word as int)%2048
  {}
  lemma Low12(word: bv64)
    requires word < 4096
    ensures (word & 4095) as int == (word as int)%4096
  {}
  lemma {:isolate_assertions} LowBits(word: bv64, bits: T.I)
    requires word < 4096 && 1 <= bits <= 12
    ensures (word & ((Pow2(bits)-1) as bv64)) as int == (word as int)%S.Pow2(bits as int)
  {
    if bits == 1 { Low1(word); assert Pow2(bits) == 2; assert (word & ((Pow2(bits)-1) as bv64)) as int == (word as int)%S.Pow2(bits as int); }
    else if bits == 2 { Low2(word); assert Pow2(bits) == 4; assert (word & ((Pow2(bits)-1) as bv64)) as int == (word as int)%S.Pow2(bits as int); }
    else if bits == 3 { Low3(word); assert Pow2(bits) == 8; assert (word & ((Pow2(bits)-1) as bv64)) as int == (word as int)%S.Pow2(bits as int); }
    else if bits == 4 { Low4(word); assert Pow2(bits) == 16; assert (word & ((Pow2(bits)-1) as bv64)) as int == (word as int)%S.Pow2(bits as int); }
    else if bits == 5 { Low5(word); assert Pow2(bits) == 32; assert (word & ((Pow2(bits)-1) as bv64)) as int == (word as int)%S.Pow2(bits as int); }
    else if bits == 6 { Low6(word); assert Pow2(bits) == 64; assert (word & ((Pow2(bits)-1) as bv64)) as int == (word as int)%S.Pow2(bits as int); }
    else if bits == 7 { Low7(word); assert Pow2(bits) == 128; assert (word & ((Pow2(bits)-1) as bv64)) as int == (word as int)%S.Pow2(bits as int); }
    else if bits == 8 { Low8(word); assert Pow2(bits) == 256; assert (word & ((Pow2(bits)-1) as bv64)) as int == (word as int)%S.Pow2(bits as int); }
    else if bits == 9 { Low9(word); assert Pow2(bits) == 512; assert (word & ((Pow2(bits)-1) as bv64)) as int == (word as int)%S.Pow2(bits as int); }
    else if bits == 10 { Low10(word); assert Pow2(bits) == 1024; assert (word & ((Pow2(bits)-1) as bv64)) as int == (word as int)%S.Pow2(bits as int); }
    else if bits == 11 { Low11(word); assert Pow2(bits) == 2048; assert (word & ((Pow2(bits)-1) as bv64)) as int == (word as int)%S.Pow2(bits as int); }
    else if bits == 12 { Low12(word); assert Pow2(bits) == 4096; assert (word & ((Pow2(bits)-1) as bv64)) as int == (word as int)%S.Pow2(bits as int); }
  }
  // Payload extraction has no division/remainder. Both counts are public,
  // proved small enough that JVM shift masking cannot change their meaning.
  // Untraced: NativeSampling calls it inside expressions, so the caller records
  // Call(site,8,3) + ExtractTrace(bits).
  opaque ghost function ExtractTrace(bits: T.I): seq<int>
    requires 0 <= bits <= 12
  { ST.Ops(0,0,0,0,0,0,1) + ST.Call(1,3,1) + Pow2Trace(bits) + ST.Ops(0,1,0,0,0,1,0) }
  opaque function {:isolate_assertions} Extract(value: T.L, shift: T.I, bits: T.I): T.I
    requires 0 <= value < 4096 && 0 <= shift <= 12 && 1 <= bits <= 12
    ensures Extract(value,shift,bits) as int == ((value as int)/Power(shift as int))%S.Pow2(bits as int)
    ensures 0 <= Extract(value,shift,bits) as int < S.Pow2(bits as int)
  {
    var word: bv64 := value as bv64;
    assert word as int == value as int;
    assert word < 4096;
    ShiftRight(word,shift);
    var shifted := word >> shift;
    assert shifted as int == (value as int)/Power(shift as int);
    assert shifted < 4096;
    LowBits(shifted,bits);
    var masked := shifted & ((Pow2(bits)-1) as bv64);
    assert masked as int == (shifted as int)%S.Pow2(bits as int);
    masked as T.I
  }
  // Untraced for the same reason as Extract (its callers' proofs stay as small as
  // before): the caller records Call(site,9,2) + ShiftTrace().
  opaque ghost function ShiftTrace(): seq<int>
  { ST.Ops(0,0,0,0,0,0,1) }
  opaque function {:isolate_assertions} Shift(value: T.L, shift: T.I): T.I
    requires 0 <= value < 4096 && 0 <= shift <= 12
    ensures Shift(value,shift) as int == (value as int)/Power(shift as int)
    ensures 0 <= Shift(value,shift) < 4096
  {
    var word: bv64 := value as bv64;
    assert word as int == value as int;
    assert word < 4096;
    ShiftRight(word,shift);
    (word >> shift) as T.I
  }
  // Division is restricted to explicit, nonnegative public metadata helpers.
  // Untraced for the same reason as Extract.
  opaque ghost function PublicDivTrace(): seq<int>
  { ST.Ops(0,0,0,1,0,0,0) }
  function PublicDiv(value: T.I, divisor: T.I): T.I
    requires 0 <= value && 1 <= divisor <= 8
    ensures PublicDiv(value,divisor) as int == (value as int)/(divisor as int)
    ensures 0 <= PublicDiv(value,divisor) <= value
  { value/divisor }
  opaque ghost function PublicModTrace(): seq<int>
  { ST.Ops(0,0,0,0,1,0,0) }
  function PublicMod(value: T.I, divisor: T.I): T.I
    requires 0 <= value && 1 <= divisor <= 8
    ensures PublicMod(value,divisor) as int == (value as int)%(divisor as int)
    ensures 0 <= PublicMod(value,divisor) < divisor
  { value%divisor }
  lemma CompressionPowerBound(d: int)
    requires 1 <= d <= 11
    ensures S.Pow2(d) <= 2048
  {}
  lemma CompressionQuotientBound(dividend: int)
    requires 0 <= dividend <= 6817408
    ensures 0 <= dividend/3329 <= 2048
  {}
  opaque ghost function CompressTrace(d: T.I): seq<int>
    requires 0 <= d <= 12
  {
    ST.Call(1,3,1) + Pow2Trace(d) + ST.Ops(1,0,1,0,0,0,0) + ST.Ops(0,0,1,0,0,0,0) + ST.Ops(0,0,0,0,0,0,1)
    + ST.Ops(0,1,1,0,0,0,0) + ST.Ops(1,1,0,0,0,0,0) + ST.Ops(0,0,0,0,0,1,1) + ST.Ops(1,0,0,0,0,0,0)
    + ST.Call(2,8,3) + ExtractTrace(d)
  }
  // The trace is assigned once, after the proof steps, so the arithmetic
  // assertions above it are verified without the sequence terms in scope.
  method {:isolate_assertions} Compress(x: T.I, d: T.I) returns (r: T.I, ghost trace: seq<int>)
    requires 0 <= x < 3329 && 1 <= d <= 11
    ensures 0 <= r as int < S.Pow2(d as int) && r as int == S.Compress(x as int,d as int)
    ensures trace == CompressTrace(d)
  {
    var p := Pow2(d);
    CompressionPowerBound(d as int);
    A.ProductBound(p as int,x as int,2048,3328);
    var dividend: T.I := p*x + 1664;
    assert dividend as int == S.Pow2(d as int)*(x as int)+S.Q/2;
    CompressionQuotientBound(dividend as int);
    var product: T.L := (dividend as T.L)*5039;
    assert product as int == (dividend as int)*5039;
    F.NativeShift24(product);
    var quotient: T.I := ((product as bv64) >> (24 as T.I)) as T.I;
    F.BarrettBounds(dividend as int);
    var remainder: T.I := dividend-quotient*3329;
    var biased: T.I := remainder+32768-3329;
    var correction: T.I := (((biased as bv64) >> (15 as T.I)) & 1) as T.I;
    ghost var small := remainder < 3329;
    if small {
      assert 0 <= biased < 32768;
      assert (biased as bv64) < 32768;
      assert correction == 0;
    } else {
      assert 32768 <= biased < 65536;
      assert 32768 <= (biased as bv64) < 65536;
      assert correction == 1;
    }
    var rounded: T.I := quotient+correction;
    assert rounded as int == (dividend as int)/3329;
    assert 0 <= rounded as int <= 2048;
    r := Extract(rounded as T.L,0,d);
    assert r as int == (rounded as int)%S.Pow2(d as int);
    trace := ST.Call(1,3,1) + Pow2Trace(d) + ST.Ops(1,0,1,0,0,0,0) + ST.Ops(0,0,1,0,0,0,0) + ST.Ops(0,0,0,0,0,0,1)
      + ST.Ops(0,1,1,0,0,0,0) + ST.Ops(1,1,0,0,0,0,0) + ST.Ops(0,0,0,0,0,1,1) + ST.Ops(1,0,0,0,0,0,0)
      + ST.Call(2,8,3) + ExtractTrace(d);
    reveal CompressTrace();
  }
  opaque ghost function DecompressionScaleTrace(d: T.I): seq<int>
    requires 1 <= d <= 11
  { ST.Branch(1,(d == 1)) + (if (d == 1) then [] else ST.Branch(2,(d == 2)) + (if (d == 2) then [] else ST.Branch(3,(d == 3)) + (if (d == 3) then [] else ST.Branch(4,(d == 4)) + (if (d == 4) then [] else ST.Branch(5,(d == 5)) + (if (d == 5) then [] else ST.Branch(6,(d == 6)) + (if (d == 6) then [] else ST.Branch(7,(d == 7)) + (if (d == 7) then [] else ST.Branch(8,(d == 8)) + (if (d == 8) then [] else ST.Branch(9,(d == 9)) + (if (d == 9) then [] else ST.Branch(10,(d == 10)) + (if (d == 10) then [] else [])))))))))) }
  function DecompressionScale(d: T.I): T.L
    requires 1 <= d <= 11
    ensures 8192 <= DecompressionScale(d) <= 8388608
    ensures (DecompressionScale(d) as int)*S.Pow2(d as int) == 16777216
  { if d == 1 then 8388608 else if d == 2 then 4194304 else if d == 3 then 2097152 else if d == 4 then 1048576 else if d == 5 then 524288 else if d == 6 then 262144 else if d == 7 then 131072 else if d == 8 then 65536 else if d == 9 then 32768 else if d == 10 then 16384 else 8192 }
  lemma ScaleDivision(value: int, d: T.I)
    requires 0 <= value && 1 <= d <= 11
    ensures (value*(DecompressionScale(d) as int))/16777216 == value/S.Pow2(d as int)
  {
    if d == 1 { assert (value*8388608)/16777216 == value/2; }
    else if d == 2 { assert (value*4194304)/16777216 == value/4; }
    else if d == 3 { assert (value*2097152)/16777216 == value/8; }
    else if d == 4 { assert (value*1048576)/16777216 == value/16; }
    else if d == 5 { assert (value*524288)/16777216 == value/32; }
    else if d == 6 { assert (value*262144)/16777216 == value/64; }
    else if d == 7 { assert (value*131072)/16777216 == value/128; }
    else if d == 8 { assert (value*65536)/16777216 == value/256; }
    else if d == 9 { assert (value*32768)/16777216 == value/512; }
    else if d == 10 { assert (value*16384)/16777216 == value/1024; }
    else if d == 11 { assert (value*8192)/16777216 == value/2048; }
  }
  opaque ghost function DecompressTrace(d: T.I): seq<int>
    requires 1 <= d <= 11
  {
    ST.Call(1,3,1) + Pow2Trace(d) + ST.Ops(0,0,1,0,0,0,0) + ST.Call(2,10,2) + PublicDivTrace()
    + ST.Ops(1,0,0,0,0,0,0) + ST.Call(3,13,1) + DecompressionScaleTrace(d)
    + ST.Ops(0,0,1,0,0,0,0) + ST.Ops(0,0,0,0,0,0,1)
  }
  method {:isolate_assertions} Decompress(y: T.I, d: T.I) returns (r: T.I, ghost trace: seq<int>)
    requires 1 <= d <= 11 && 0 <= y as int < S.Pow2(d as int)
    ensures 0 <= r < 3329 && r as int == S.Decompress(y as int,d as int)
    ensures trace == DecompressTrace(d)
  {
    var p := Pow2(d);
    trace := ST.Call(1,3,1) + Pow2Trace(d);
    var dividend: T.I := 3329*y + PublicDiv(p,2);
    trace := trace + ST.Ops(0,0,1,0,0,0,0) + ST.Call(2,10,2) + PublicDivTrace() + ST.Ops(1,0,0,0,0,0,0);
    assert dividend as int == 3329*(y as int)+S.Pow2(d as int)/2;
    var scale := DecompressionScale(d);
    trace := trace + ST.Call(3,13,1) + DecompressionScaleTrace(d);
    var product: T.L := (dividend as T.L)*scale;
    trace := trace + ST.Ops(0,0,1,0,0,0,0);
    assert 0 <= product < 137438953472;
    F.NativeShift24(product);
    r := ((product as bv64) >> (24 as T.I)) as T.I;
    trace := trace + ST.Ops(0,0,0,0,0,0,1);
    ScaleDivision(dividend as int,d);
    assert r as int == (dividend as int)/S.Pow2(d as int);
    reveal DecompressTrace();
  }
  opaque ghost function GroupValueTrace(d: T.I, g: T.I): seq<int>
    requires S.Width(d as int) && 0 <= g as int < 256/S.GroupWords(d as int)
  { var k := (g * GroupWords(d)); ST.Call(1,4,1) + GroupWordsTrace(d) + ST.Ops(0,0,1,0,0,0,0) + ST.Branch(2,(d == 1)) + (if (d == 1) then ST.Read(3,0,(k) as int) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(4,0,((k + 1)) as int) + ST.Ops(2,0,1,0,0,0,0) + ST.Read(5,0,((k + 2)) as int) + ST.Ops(2,0,1,0,0,0,0) + ST.Read(6,0,((k + 3)) as int) + ST.Ops(2,0,1,0,0,0,0) + ST.Read(7,0,((k + 4)) as int) + ST.Ops(2,0,1,0,0,0,0) + ST.Read(8,0,((k + 5)) as int) + ST.Ops(2,0,1,0,0,0,0) + ST.Read(9,0,((k + 6)) as int) + ST.Ops(2,0,1,0,0,0,0) + ST.Read(10,0,((k + 7)) as int) + ST.Ops(1,0,1,0,0,0,0) else ST.Branch(11,(d == 4)) + (if (d == 4) then ST.Read(12,0,(k) as int) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(13,0,((k + 1)) as int) + ST.Ops(1,0,1,0,0,0,0) else ST.Branch(14,(d == 10)) + (if (d == 10) then ST.Read(15,0,(k) as int) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(16,0,((k + 1)) as int) + ST.Ops(2,0,1,0,0,0,0) + ST.Read(17,0,((k + 2)) as int) + ST.Ops(2,0,1,0,0,0,0) + ST.Read(18,0,((k + 3)) as int) + ST.Ops(1,0,1,0,0,0,0) else ST.Read(19,0,(k) as int) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(20,0,((k + 1)) as int) + ST.Ops(1,0,1,0,0,0,0)))) }
  function {:isolate_assertions} GroupValue(f: array<T.I>, d: T.I, g: T.I): T.L
    requires S.Words(T.Ints(f),d as int) && 0 <= g as int < 256/S.GroupWords(d as int)
    reads f
    ensures GroupValue(f,d,g) as int == S.GroupValue(T.Ints(f),d as int,g as int)
    ensures 0 <= GroupValue(f,d,g) < 1099511627776
    ensures d == 1 || d == 4 ==> GroupValue(f,d,g) < 256
  {
    reveal S.GroupValue;
    var k := g*GroupWords(d);
    if d == 1 then (f[k] as T.L)+2*(f[k+1] as T.L)+4*(f[k+2] as T.L)+8*(f[k+3] as T.L)+16*(f[k+4] as T.L)+32*(f[k+5] as T.L)+64*(f[k+6] as T.L)+128*(f[k+7] as T.L)
    else if d == 4 then (f[k] as T.L)+16*(f[k+1] as T.L)
    else if d == 10 then (f[k] as T.L)+1024*(f[k+1] as T.L)+1048576*(f[k+2] as T.L)+1073741824*(f[k+3] as T.L)
    else (f[k] as T.L)+4096*(f[k+1] as T.L)
  }
  // Ghost-only per-byte radix decompositions keep the packing proof linear
  // and independently bounded for each public byte index.
  lemma EncodeTenLowByte(a: int, b: int, c: int, d: int)
    requires 0 <= a < 1024 && 0 <= b < 1024 && 0 <= c < 1024 && 0 <= d < 1024
    ensures (a+1024*b+1048576*c+1073741824*d)%256 == a%256
  {
    assert a+1024*b+1048576*c+1073741824*d == a%256+256*(a/256+4*b+4096*c+4194304*d);
  }
  lemma EncodeTenByte1Proof(a: int, b: int, c: int, d: int)
    requires 0 <= a < 1024 && 0 <= b < 1024 && 0 <= c < 1024 && 0 <= d < 1024
    ensures ((a+1024*b+1048576*c+1073741824*d)/256)%256 == a/256+4*(b%64)
  {
    var low := a%256;
    var digit := a/256+4*(b%64);
    var high := b/64+16*c+16384*d;
    assert 0 <= low < 256;
    assert 0 <= digit < 256;
    assert a+1024*b+1048576*c+1073741824*d == low+256*(digit+256*high);
    assert (a+1024*b+1048576*c+1073741824*d)/256 == digit+256*high;
  }
  lemma EncodeTenByte2Proof(a: int, b: int, c: int, d: int)
    requires 0 <= a < 1024 && 0 <= b < 1024 && 0 <= c < 1024 && 0 <= d < 1024
    ensures ((a+1024*b+1048576*c+1073741824*d)/65536)%256 == b/64+16*(c%16)
  {
    var low := a+1024*(b%64);
    var digit := b/64+16*(c%16);
    var high := c/16+64*d;
    assert 0 <= low < 65536;
    assert 0 <= digit < 256;
    assert a+1024*b+1048576*c+1073741824*d == low+65536*(digit+256*high);
    assert (a+1024*b+1048576*c+1073741824*d)/65536 == digit+256*high;
  }
  lemma EncodeTenByte3Proof(a: int, b: int, c: int, d: int)
    requires 0 <= a < 1024 && 0 <= b < 1024 && 0 <= c < 1024 && 0 <= d < 1024
    ensures ((a+1024*b+1048576*c+1073741824*d)/16777216)%256 == c/16+64*(d%4)
  {
    var low := a+1024*b+1048576*(c%16);
    var digit := c/16+64*(d%4);
    var high := d/4;
    assert 0 <= low < 16777216;
    assert 0 <= digit < 256;
    assert a+1024*b+1048576*c+1073741824*d == low+16777216*(digit+256*high);
    assert (a+1024*b+1048576*c+1073741824*d)/16777216 == digit+256*high;
  }
  lemma EncodeTenByte4Proof(a: int, b: int, c: int, d: int)
    requires 0 <= a < 1024 && 0 <= b < 1024 && 0 <= c < 1024 && 0 <= d < 1024
    ensures ((a+1024*b+1048576*c+1073741824*d)/4294967296)%256 == d/4
  {
    var low := a+1024*b+1048576*c+1073741824*(d%4);
    var digit := d/4;
    var high := 0;
    assert 0 <= low < 4294967296;
    assert 0 <= digit < 256;
    assert a+1024*b+1048576*c+1073741824*d == low+4294967296*(digit+256*high);
    assert (a+1024*b+1048576*c+1073741824*d)/4294967296 == digit+256*high;
  }
  lemma EncodeTen(a: int, b: int, c: int, d: int, at: int)
    requires 0 <= a < 1024 && 0 <= b < 1024 && 0 <= c < 1024 && 0 <= d < 1024 && 0 <= at < 5
    ensures ((a+1024*b+1048576*c+1073741824*d)/S.BytePower(at))%256 ==
      (if at == 0 then a%256 else if at == 1 then a/256+4*(b%64)
       else if at == 2 then b/64+16*(c%16) else if at == 3 then c/16+64*(d%4) else d/4)
  {
    if at == 0 { EncodeTenLowByte(a,b,c,d); }
    else if at == 1 { EncodeTenByte1Proof(a,b,c,d); }
    else if at == 2 { EncodeTenByte2Proof(a,b,c,d); }
    else if at == 3 { EncodeTenByte3Proof(a,b,c,d); }
    else { EncodeTenByte4Proof(a,b,c,d); }
  }
  lemma EncodeTwelve(a: int, b: int, at: int)
    requires 0 <= a < 4096 && 0 <= b < 4096 && 0 <= at < 3
    ensures ((a+4096*b)/S.BytePower(at))%256 ==
      (if at == 0 then a%256 else if at == 1 then a/256+16*(b%16) else b/16)
  { if at == 0 {} else if at == 1 {} else {} }
  lemma DecodeTen(a: int, b: int, c: int, d: int, e: int, at: int)
    requires 0 <= a < 256 && 0 <= b < 256 && 0 <= c < 256 && 0 <= d < 256 && 0 <= e < 256 && 0 <= at < 4
    ensures ((a+256*b+65536*c+16777216*d+4294967296*e)/S.WordPower(10,at))%1024 ==
      (if at == 0 then a+256*(b%4) else if at == 1 then b/4+64*(c%16)
       else if at == 2 then c/16+16*(d%64) else d/64+4*e)
  { if at == 0 {} else if at == 1 {} else if at == 2 {} else {} }
  lemma DecodeTwelve(a: int, b: int, c: int, at: int)
    requires 0 <= a < 256 && 0 <= b < 256 && 0 <= c < 256 && 0 <= at < 2
    ensures ((a+256*b+65536*c)/S.WordPower(12,at))%4096 ==
      (if at == 0 then a+256*(b%16) else b/16+16*c)
  { if at == 0 {} else {} }
  // Untraced (see Extract): the packed-byte encoders keep their value-only
  // signatures because the tuple form needs 44M resource units for the value
  // postcondition alone; the caller records Call(site,id,arity) followed by the
  // trace function the coverage checker derives from the body, which mirrors
  // the body's if-expression.
  opaque ghost function EncodeTenByteTrace(at: T.I): seq<int>
    requires 0 <= at < 5
  { ST.Branch(1,(at == 0)) + (if (at == 0) then ST.Call(2,8,3) + ExtractTrace(8) else ST.Branch(3,(at == 1)) + (if (at == 1) then ST.Call(4,9,2) + ShiftTrace() + ST.Call(5,8,3) + ExtractTrace(6) + ST.Ops(1,0,1,0,0,0,0) else ST.Branch(6,(at == 2)) + (if (at == 2) then ST.Call(7,9,2) + ShiftTrace() + ST.Call(8,8,3) + ExtractTrace(4) + ST.Ops(1,0,1,0,0,0,0) else ST.Branch(9,(at == 3)) + (if (at == 3) then ST.Call(10,9,2) + ShiftTrace() + ST.Call(11,8,3) + ExtractTrace(2) + ST.Ops(1,0,1,0,0,0,0) else ST.Call(12,9,2) + ShiftTrace())))) }
  opaque function {:isolate_assertions} EncodeTenByte(a: T.I, b: T.I, c: T.I, d: T.I, at: T.I): bv8
    requires 0 <= a < 1024 && 0 <= b < 1024 && 0 <= c < 1024 && 0 <= d < 1024 && 0 <= at < 5
    ensures EncodeTenByte(a,b,c,d,at) as int == ((a as int)+1024*(b as int)+1048576*(c as int)+1073741824*(d as int))/S.BytePower(at as int)%256
  {
    EncodeTen(a as int,b as int,c as int,d as int,at as int);
    (if at == 0 then Extract(a as T.L,0,8)
     else if at == 1 then Shift(a as T.L,8)+4*Extract(b as T.L,0,6)
     else if at == 2 then Shift(b as T.L,6)+16*Extract(c as T.L,0,4)
     else if at == 3 then Shift(c as T.L,4)+64*Extract(d as T.L,0,2)
     else Shift(d as T.L,2)) as bv8
  }
  opaque ghost function EncodeTwelveByteTrace(at: T.I): seq<int>
    requires 0 <= at < 3
  { ST.Branch(1,(at == 0)) + (if (at == 0) then ST.Call(2,8,3) + ExtractTrace(8) else ST.Branch(3,(at == 1)) + (if (at == 1) then ST.Call(4,9,2) + ShiftTrace() + ST.Call(5,8,3) + ExtractTrace(4) + ST.Ops(1,0,1,0,0,0,0) else ST.Call(6,9,2) + ShiftTrace())) }
  opaque function {:isolate_assertions} EncodeTwelveByte(a: T.I, b: T.I, at: T.I): bv8
    requires 0 <= a < 4096 && 0 <= b < 4096 && 0 <= at < 3
    ensures EncodeTwelveByte(a,b,at) as int == ((a as int)+4096*(b as int))/S.BytePower(at as int)%256
  {
    EncodeTwelve(a as int,b as int,at as int);
    (if at == 0 then Extract(a as T.L,0,8)
     else if at == 1 then Shift(a as T.L,8)+16*Extract(b as T.L,0,4)
     else Shift(b as T.L,4)) as bv8
  }
  opaque ghost function DecodeTenWordTrace(at: T.I): seq<int>
    requires 0 <= at < 4
  { ST.Branch(1,(at == 0)) + (if (at == 0) then ST.Call(2,8,3) + ExtractTrace(2) + ST.Ops(1,0,1,0,0,0,0) else ST.Branch(3,(at == 1)) + (if (at == 1) then ST.Call(4,9,2) + ShiftTrace() + ST.Call(5,8,3) + ExtractTrace(4) + ST.Ops(1,0,1,0,0,0,0) else ST.Branch(6,(at == 2)) + (if (at == 2) then ST.Call(7,9,2) + ShiftTrace() + ST.Call(8,8,3) + ExtractTrace(6) + ST.Ops(1,0,1,0,0,0,0) else ST.Call(9,9,2) + ShiftTrace() + ST.Ops(1,0,1,0,0,0,0)))) }
  opaque function {:isolate_assertions} DecodeTenWord(a: T.I, b: T.I, c: T.I, d: T.I, e: T.I, at: T.I): T.I
    requires 0 <= a < 256 && 0 <= b < 256 && 0 <= c < 256 && 0 <= d < 256 && 0 <= e < 256 && 0 <= at < 4
    ensures DecodeTenWord(a,b,c,d,e,at) as int == ((a as int)+256*(b as int)+65536*(c as int)+16777216*(d as int)+4294967296*(e as int))/S.WordPower(10,at as int)%1024
    ensures 0 <= DecodeTenWord(a,b,c,d,e,at) < 1024
  {
    DecodeTen(a as int,b as int,c as int,d as int,e as int,at as int);
    if at == 0 then (a as T.I)+256*Extract(b as T.L,0,2)
    else if at == 1 then Shift(b as T.L,2)+64*Extract(c as T.L,0,4)
    else if at == 2 then Shift(c as T.L,4)+16*Extract(d as T.L,0,6)
    else Shift(d as T.L,6)+4*(e as T.I)
  }
  opaque ghost function DecodeTwelveWordTrace(at: T.I): seq<int>
    requires 0 <= at < 2
  { ST.Branch(1,(at == 0)) + (if (at == 0) then ST.Call(2,8,3) + ExtractTrace(4) + ST.Ops(1,0,1,0,0,0,0) else ST.Call(3,9,2) + ShiftTrace() + ST.Ops(1,0,1,0,0,0,0)) }
  opaque function {:isolate_assertions} DecodeTwelveWord(a: T.I, b: T.I, c: T.I, at: T.I): T.I
    requires 0 <= a < 256 && 0 <= b < 256 && 0 <= c < 256 && 0 <= at < 2
    ensures DecodeTwelveWord(a,b,c,at) as int == ((a as int)+256*(b as int)+65536*(c as int))/S.WordPower(12,at as int)%4096
    ensures 0 <= DecodeTwelveWord(a,b,c,at) < 4096
  {
    DecodeTwelve(a as int,b as int,c as int,at as int);
    if at == 0 then (a as T.I)+256*Extract(b as T.L,0,4)
    else Shift(b as T.L,4)+16*(c as T.I)
  }
  opaque ghost function EncodedByteTrace(d: T.I, i: T.I): seq<int>
    requires S.Width(d as int) && 0 <= i as int < 32*(d as int)
  { var group := PublicDiv(i,GroupBytes(d)); var at := PublicMod(i,GroupBytes(d)); var k := (group * GroupWords(d)); ST.Call(1,5,1) + GroupBytesTrace(d) + ST.Call(2,10,2) + PublicDivTrace() + ST.Call(3,5,1) + GroupBytesTrace(d) + ST.Call(4,11,2) + PublicModTrace() + ST.Call(5,4,1) + GroupWordsTrace(d) + ST.Ops(0,0,1,0,0,0,0) + ST.Branch(6,(d == 1)) + ST.Branch(7,((d == 1) || (d == 4))) + (if ((d == 1) || (d == 4)) then ST.Call(8,15,3) + GroupValueTrace(d,group) else ST.Branch(9,(d == 10)) + (if (d == 10) then ST.Read(10,0,(k) as int) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(11,0,((k + 1)) as int) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(12,0,((k + 2)) as int) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(13,0,((k + 3)) as int) + ST.Call(14,16,5) + EncodeTenByteTrace(at) else ST.Read(15,0,(k) as int) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(16,0,((k + 1)) as int) + ST.Call(17,17,3) + EncodeTwelveByteTrace(at))) }
  opaque function {:isolate_assertions} EncodedByte(f: array<T.I>, d: T.I, i: T.I): bv8
    requires S.Words(T.Ints(f),d as int) && 0 <= i < 32*d
    reads f
    ensures EncodedByte(f,d,i) == S.EncodedByte(T.Ints(f),d as int,i as int)
  {
    var group := PublicDiv(i,GroupBytes(d));
    var at := PublicMod(i,GroupBytes(d));
    var k := group*GroupWords(d);
    assert forall j: int :: 0 <= j < 256 ==> T.Ints(f)[j] == f[j] as int;
    assert forall j: int :: 0 <= j < 256 ==> 0 <= f[j] as int < (if d == 12 then 3329 else S.Pow2(d as int));
    reveal S.EncodedByte, S.GroupValue;
    if d == 1 || d == 4 then GroupValue(f,d,group) as bv8
    else if d == 10 then EncodeTenByte(f[k],f[k+1],f[k+2],f[k+3],at)
    else EncodeTwelveByte(f[k],f[k+1],at)
  }
  ghost function EncodeStep(d: T.I, i: int): seq<int>
    requires S.Width(d as int) && 0 <= i < 32*(d as int)
  { ST.LoopCheck(4,true,i) + ST.Call(5,20,3) + EncodedByteTrace(d,i as T.I) + ST.Write(6,1,i) }
  // The UpTo accumulators are opaque: loop exits instantiate them at literal
  // sizes, which an unfoldable definition would unroll.
  opaque ghost function EncodeUpTo(d: T.I, n: nat): seq<int>
    requires S.Width(d as int) && n <= 32*(d as int)
  { if n == 0 then [] else EncodeUpTo(d,n-1) + EncodeStep(d,n-1) }
  lemma EncodeUpToZero(d: T.I)
    requires S.Width(d as int)
    ensures EncodeUpTo(d,0) == []
  { reveal EncodeUpTo(); }
  lemma EncodeUpToStep(d: T.I, n: nat)
    requires S.Width(d as int) && n < 32*(d as int)
    ensures EncodeUpTo(d,n+1) == EncodeUpTo(d,n) + EncodeStep(d,n)
  { reveal EncodeUpTo(); }
  opaque ghost function EncodeTrace(d: T.I): seq<int>
    requires S.Width(d as int)
  {
    ST.Ops(0,0,1,0,0,0,0) + ST.Alloc(1,32*(d as int)) + ST.Ops(0,0,1,0,0,0,0)
    + ST.LoopBound(2,0) + ST.LoopBound(3,32*(d as int)) + EncodeUpTo(d,32*(d as int))
    + ST.LoopCheck(4,false,32*(d as int))
  }
  method {:isolate_assertions} Encode(f: array<T.I>, d: T.I) returns (b: array<bv8>, ghost trace: seq<int>)
    requires S.Words(T.Ints(f),d as int)
    ensures fresh(b) && T.Bytes(b) == S.Encoded(T.Ints(f),d as int) && b.Length == 32*(d as int)
    ensures T.Ints(f) == old(T.Ints(f))
    ensures trace == EncodeTrace(d)
  {
    reveal S.Encoded;
    b := new bv8[32*d];
    trace := ST.Ops(0,0,1,0,0,0,0) + ST.Alloc(1,(32*d) as int);
    trace := trace + ST.Ops(0,0,1,0,0,0,0) + ST.LoopBound(2,0) + ST.LoopBound(3,(32*d) as int);
    ghost var prefix := trace;
    EncodeUpToZero(d);
    for i: T.I := 0 to 32*d
      modifies b
      invariant forall j: int :: 0 <= j < i as int ==> b[j] == S.EncodedByte(T.Ints(f),d as int,j)
      invariant trace == prefix + EncodeUpTo(d,i as int)
    {
      EncodeUpToStep(d,i as int);
      trace := trace + ST.LoopCheck(4,true,i as int) + ST.Call(5,20,3) + EncodedByteTrace(d,i) + ST.Write(6,1,i as int);
      b[i] := EncodedByte(f,d,i);
    }
    trace := trace + ST.LoopCheck(4,false,(32*d) as int);
    reveal EncodeTrace();
  }
  opaque ghost function ByteGroupTrace(d: T.I, g: T.I): seq<int>
    requires S.Width(d as int) && 0 <= g as int < 256/S.GroupWords(d as int)
  { var k := (g * GroupBytes(d)); ST.Call(1,5,1) + GroupBytesTrace(d) + ST.Ops(0,0,1,0,0,0,0) + ST.Branch(2,(d == 10)) + (if (d == 10) then ST.Read(3,1,(k) as int) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(4,1,((k + 1)) as int) + ST.Ops(2,0,1,0,0,0,0) + ST.Read(5,1,((k + 2)) as int) + ST.Ops(2,0,1,0,0,0,0) + ST.Read(6,1,((k + 3)) as int) + ST.Ops(2,0,1,0,0,0,0) + ST.Read(7,1,((k + 4)) as int) + ST.Ops(1,0,1,0,0,0,0) else ST.Branch(8,(d == 12)) + (if (d == 12) then ST.Read(9,1,(k) as int) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(10,1,((k + 1)) as int) + ST.Ops(2,0,1,0,0,0,0) + ST.Read(11,1,((k + 2)) as int) + ST.Ops(1,0,1,0,0,0,0) else ST.Read(12,1,(k) as int))) }
  function ByteGroup(b: array<bv8>, d: T.I, g: T.I): T.L
    requires Width(d) && b.Length == 32*(d as int) && 0 <= g < 256/GroupWords(d)
    reads b
    ensures ByteGroup(b,d,g) as int == S.ByteGroup(T.Bytes(b),d as int,g as int)
    ensures 0 <= ByteGroup(b,d,g) < 1099511627776
  {
    reveal S.ByteGroup;
    var k := g*GroupBytes(d);
    if d == 10 then (b[k] as T.L)+256*(b[k+1] as T.L)+65536*(b[k+2] as T.L)+16777216*(b[k+3] as T.L)+4294967296*(b[k+4] as T.L)
    else if d == 12 then (b[k] as T.L)+256*(b[k+1] as T.L)+65536*(b[k+2] as T.L)
    else b[k] as T.L
  }
  opaque ghost function DecodedWordTrace(d: T.I, i: T.I): seq<int>
    requires S.Width(d as int) && 0 <= i < 256
  { var group := PublicDiv(i,GroupWords(d)); var at := PublicMod(i,GroupWords(d)); var k := (group * GroupBytes(d)); ST.Call(1,4,1) + GroupWordsTrace(d) + ST.Call(2,10,2) + PublicDivTrace() + ST.Call(3,4,1) + GroupWordsTrace(d) + ST.Call(4,11,2) + PublicModTrace() + ST.Call(5,5,1) + GroupBytesTrace(d) + ST.Ops(0,0,1,0,0,0,0) + ST.Branch(6,(d == 1)) + ST.Branch(7,((d == 1) || (d == 4))) + (if ((d == 1) || (d == 4)) then ST.Read(8,1,(k) as int) + ST.Ops(0,0,1,0,0,0,0) + ST.Call(9,8,3) + ExtractTrace(d) else ST.Branch(10,(d == 10)) + (if (d == 10) then ST.Read(11,1,(k) as int) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(12,1,((k + 1)) as int) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(13,1,((k + 2)) as int) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(14,1,((k + 3)) as int) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(15,1,((k + 4)) as int) + ST.Call(16,18,6) + DecodeTenWordTrace(at) else ST.Read(17,1,(k) as int) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(18,1,((k + 1)) as int) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(19,1,((k + 2)) as int) + ST.Call(20,19,4) + DecodeTwelveWordTrace(at))) }
  opaque function {:isolate_assertions} DecodedWord(b: array<bv8>, d: T.I, i: T.I): T.I
    requires Width(d) && b.Length == 32*(d as int) && 0 <= i < 256
    reads b
    ensures DecodedWord(b,d,i) as int == S.DecodedWord(T.Bytes(b),d as int,i as int)
    ensures 0 <= DecodedWord(b,d,i) as int < S.Pow2(d as int)
  {
    var group := PublicDiv(i,GroupWords(d));
    var at := PublicMod(i,GroupWords(d));
    var k := group*GroupBytes(d);
    assert Power((d as int)*(at as int)) == S.WordPower(d as int,at as int);
    reveal S.DecodedWord, S.ByteGroup;
    if d == 1 || d == 4 then Extract(b[k] as T.L,d*at,d)
    else if d == 10 then DecodeTenWord(b[k] as T.I,b[k+1] as T.I,b[k+2] as T.I,b[k+3] as T.I,b[k+4] as T.I,at)
    else DecodeTwelveWord(b[k] as T.I,b[k+1] as T.I,b[k+2] as T.I,at)
  }
  // ---------- canonical check: released first-invalid index ----------
  // Index of the first coefficient outside [0,3329); |f| when there is none.
  ghost function FirstInvalidFrom(f: seq<int>, i: nat): int
    requires i <= |f|
    ensures i <= FirstInvalidFrom(f,i) <= |f|
    ensures forall j: int :: i <= j < FirstInvalidFrom(f,i) ==> 0 <= f[j] < 3329
    ensures FirstInvalidFrom(f,i) < |f| ==> !(0 <= f[FirstInvalidFrom(f,i)] < 3329)
    decreases |f|-i
  { if i == |f| then i else if 0 <= f[i] < 3329 then FirstInvalidFrom(f,i+1) else i }
  ghost function FirstInvalid(f: seq<int>): int
    ensures 0 <= FirstInvalid(f) <= |f|
  { FirstInvalidFrom(f,0) }
  lemma FirstInvalidIs(f: seq<int>, i: nat, k: nat)
    requires i <= k <= |f| && (forall j: int :: i <= j < k ==> 0 <= f[j] < 3329) && (k == |f| || !(0 <= f[k] < 3329))
    ensures FirstInvalidFrom(f,i) == k
    decreases k-i
  { if i < k { FirstInvalidIs(f,i+1,k); } }
  ghost function CanonicalStep(i: int, invalid: bool): seq<int>
  { ST.LoopCheck(3,true,i) + ST.Read(4,0,i) + ST.Branch(5,false) + ST.Read(6,0,i) + ST.Branch(7,invalid) }
  opaque ghost function CanonicalUpTo(n: nat): seq<int>
  { if n == 0 then [] else CanonicalUpTo(n-1) + CanonicalStep(n-1,false) }
  lemma CanonicalUpToZero()
    ensures CanonicalUpTo(0) == []
  { reveal CanonicalUpTo(); }
  lemma CanonicalUpToStep(n: nat)
    ensures CanonicalUpTo(n+1) == CanonicalUpTo(n) + CanonicalStep(n,false)
  { reveal CanonicalUpTo(); }
  // Released information: the trace is a function of `first` only.
  opaque ghost function IsCanonicalTrace(first: int): seq<int>
    requires 0 <= first <= 256
  {
    ST.LoopBound(1,0) + ST.LoopBound(2,256) + CanonicalUpTo(first)
    + (if first == 256 then ST.LoopCheck(3,false,256) else CanonicalStep(first,true))
  }
  // Callers' coefficients are nonnegative (decoded words), so `a[i] < 0` is
  // false and the second read of the guard always happens.
  method {:isolate_assertions} IsCanonical(a: array<T.I>) returns (ok: bool, ghost trace: seq<int>)
    requires a.Length == 256
    requires forall j: int :: 0 <= j < 256 ==> 0 <= a[j]
    ensures ok == S.Canonical(T.Ints(a)) && ok == T.Canonical(a)
    ensures ok == (FirstInvalid(T.Ints(a)) == 256)
    ensures trace == IsCanonicalTrace(FirstInvalid(T.Ints(a)))
  {
    trace := ST.LoopBound(1,0) + ST.LoopBound(2,256);
    ghost var prefix := trace;
    ghost var f := T.Ints(a);
    assert forall j: int :: 0 <= j < 256 ==> f[j] == a[j] as int;
    CanonicalUpToZero();
    for i: T.I := 0 to 256
      invariant forall j: int :: 0 <= j < i as int ==> 0 <= a[j] as int < 3329
      invariant trace == prefix + CanonicalUpTo(i as int)
    {
      CanonicalUpToStep(i as int);
      trace := trace + ST.LoopCheck(3,true,i as int) + ST.Read(4,0,i as int) + ST.Branch(5,a[i] < 0)
        + (if a[i] < 0 then [] else ST.Read(6,0,i as int)) + ST.Branch(7,a[i] < 0 || a[i] >= 3329);
      if a[i] < 0 || a[i] >= 3329 {
        assert T.Ints(a)[i as int] == a[i] as int;
        FirstInvalidIs(f,0,i as int);
        ok := false;
        reveal IsCanonicalTrace();
        return;
      }
    }
    trace := trace + ST.LoopCheck(3,false,256);
    assert forall j: int :: 0 <= j < 256 ==> 0 <= f[j] < 3329;
    FirstInvalidIs(f,0,256);
    ok := true;
    reveal IsCanonicalTrace();
    return;
  }

  // ---------- Decode ----------
  // Released: the first invalid word index of the decoded words (256 when the
  // words are canonical or the input is not decodable).
  ghost function DecodeFirstInvalid(bytes: seq<bv8>, d: int): int
    ensures 0 <= DecodeFirstInvalid(bytes,d) <= 256
  { if S.Width(d) && |bytes| == 32*d then FirstInvalid(S.DecodedWords(bytes,d)) else 256 }
  // For d in {1,4,10} every decoded word is below 1024, so nothing is released
  // beyond the public variant: the released index is always 256.
  lemma DecodeFirstInvalidNonModulus(bytes: seq<bv8>, d: int)
    requires d != 12
    ensures DecodeFirstInvalid(bytes,d) == 256
  {
    reveal S.DecodedWords, S.DecodedWord;
    if S.Width(d) && |bytes| == 32*d {
      var w := S.DecodedWords(bytes,d);
      assert |w| == 256;
      assert forall j: int :: 0 <= j < 256 ==> 0 <= w[j] < 3329 by {
        forall j: int | 0 <= j < 256 ensures 0 <= w[j] < 3329 {
          assert w[j] == S.DecodedWord(bytes,d,j);
          assert d == 1 || d == 4 || d == 10;
          assert S.Pow2(d) <= 1024;
        }
      }
      FirstInvalidIs(w,0,256);
    }
  }
  ghost function DecodeStep(d: T.I, i: int): seq<int>
    requires Width(d) && 0 <= i < 256
  { ST.LoopCheck(7,true,i) + ST.Call(8,23,3) + DecodedWordTrace(d,i as T.I) + ST.Write(9,0,i) }
  opaque ghost function DecodeUpTo(d: T.I, n: nat): seq<int>
    requires Width(d) && n <= 256
  { if n == 0 then [] else DecodeUpTo(d,n-1) + DecodeStep(d,n-1) }
  lemma DecodeUpToZero(d: T.I)
    requires Width(d)
    ensures DecodeUpTo(d,0) == []
  { reveal DecodeUpTo(); }
  lemma DecodeUpToStep(d: T.I, n: nat)
    requires Width(d) && n < 256
    ensures DecodeUpTo(d,n+1) == DecodeUpTo(d,n) + DecodeStep(d,n)
  { reveal DecodeUpTo(); }
  // Opaque: callers pass literal widths and lengths. `first` is the released
  // index; the variant (InvalidWidth, InvalidLength, ModulusError, Decoded) is
  // a function of d, length and `first`.
  opaque ghost function DecodeTrace(d: T.I, length: int, first: int): seq<int>
    requires 0 <= first <= 256
  {
    ST.Call(1,2,1) + WidthTrace(d) + ST.Branch(2,!S.Width(d as int)) +
    (if !S.Width(d as int) then [] else
      ST.Ops(0,0,1,0,0,0,0) + ST.Branch(3,length != 32*(d as int)) +
      (if length != 32*(d as int) then [] else
        ST.Alloc(4,256) + ST.LoopBound(5,0) + ST.LoopBound(6,256) + DecodeUpTo(d,256) + ST.LoopCheck(7,false,256)
        + ST.Call(10,24,1) + IsCanonicalTrace(first)
        + ST.Branch(11,d == 12) + ST.Branch(12,d == 12 && first != 256)
        + (if d == 12 && first != 256 then ST.Call(13,1,1) + WipeTrace(256) else [])))
  }
  method {:isolate_assertions} Decode(b: array<bv8>, d: T.I) returns (r: DecodeResult, ghost trace: seq<int>)
    requires T.JavaLength(b.Length)
    ensures Model(r) == S.Decode(T.Bytes(b),d as int)
    ensures r.Decoded? ==> S.Words(T.Ints(r.words),d as int) && fresh(r.words)
    ensures T.Bytes(b) == old(T.Bytes(b))
    ensures trace == DecodeTrace(d,b.Length,DecodeFirstInvalid(T.Bytes(b),d as int))
  {
    reveal S.DecodedWords, S.DecodedWord;
    trace := ST.Call(1,2,1) + WidthTrace(d) + ST.Branch(2,!Width(d));
    if !Width(d) { r := InvalidWidth; reveal DecodeTrace(); return; }
    trace := trace + ST.Ops(0,0,1,0,0,0,0) + ST.Branch(3,(b.Length as T.I) != 32*d);
    if (b.Length as T.I) != 32*d { r := InvalidLength; reveal DecodeTrace(); return; }
    var a := new T.I[256 as T.I];
    trace := trace + ST.Alloc(4,256) + ST.LoopBound(5,0) + ST.LoopBound(6,256);
    ghost var prefix := trace;
    DecodeUpToZero(d);
    for i: T.I := 0 to 256
      modifies a
      invariant forall j: int :: 0 <= j < i as int ==> a[j] as int == S.DecodedWord(T.Bytes(b),d as int,j)
      invariant forall j: int :: 0 <= j < i as int ==> 0 <= a[j]
      invariant trace == prefix + DecodeUpTo(d,i as int)
    {
      DecodeUpToStep(d,i as int);
      trace := trace + ST.LoopCheck(7,true,i as int) + ST.Call(8,23,3) + DecodedWordTrace(d,i) + ST.Write(9,0,i as int);
      a[i] := DecodedWord(b,d,i);
    }
    trace := trace + ST.LoopCheck(7,false,256);
    assert T.Ints(a) == S.DecodedWords(T.Bytes(b),d as int);
    var valid, canonicalTrace := IsCanonical(a);
    trace := trace + ST.Call(10,24,1) + canonicalTrace;
    trace := trace + ST.Branch(11,d == 12) + ST.Branch(12,d == 12 && !valid);
    if d == 12 && !valid {
      Wipe(a);
      trace := trace + ST.Call(13,1,1) + WipeTrace(a.Length);
      r := ModulusError;
      reveal DecodeTrace();
      return;
    }
    r := Decoded(a);
    reveal DecodeTrace();
    return;
  }
  ghost function CompressStep(d: T.I, i: int): seq<int>
    requires 1 <= d <= 11 && 0 <= i < 256
  { ST.LoopCheck(6,true,i) + ST.Read(7,0,i) + ST.Call(8,12,2) + CompressTrace(d) + ST.Write(9,2,i) }
  opaque ghost function CompressUpTo(d: T.I, n: nat): seq<int>
    requires 1 <= d <= 11 && n <= 256
  { if n == 0 then [] else CompressUpTo(d,n-1) + CompressStep(d,n-1) }
  lemma CompressUpToZero(d: T.I)
    requires 1 <= d <= 11
    ensures CompressUpTo(d,0) == []
  { reveal CompressUpTo(); }
  lemma CompressUpToStep(d: T.I, n: nat)
    requires 1 <= d <= 11 && n < 256
    ensures CompressUpTo(d,n+1) == CompressUpTo(d,n) + CompressStep(d,n)
  { reveal CompressUpTo(); }
  opaque ghost function CompressAndEncodeTrace(d: T.I): seq<int>
    requires S.Width(d as int)
  {
    ST.Branch(1,d == 12) +
    (if d == 12 then ST.Call(2,21,2) + EncodeTrace(d) else
      ST.Alloc(3,256) + ST.LoopBound(4,0) + ST.LoopBound(5,256) + CompressUpTo(d,256) + ST.LoopCheck(6,false,256)
      + ST.Call(10,21,2) + EncodeTrace(d) + ST.Call(11,1,1) + WipeTrace(256))
  }
  method {:isolate_assertions} CompressAndEncode(f: array<T.I>, d: T.I) returns (b: array<bv8>, ghost trace: seq<int>)
    requires T.Canonical(f) && Width(d)
    ensures fresh(b) && T.Bytes(b) == S.Encoded(S.CompressedWords(T.Ints(f),d as int),d as int)
    ensures b.Length == 32*(d as int) && T.Ints(f) == old(T.Ints(f))
    ensures trace == CompressAndEncodeTrace(d)
  {
    trace := ST.Branch(1,d == 12);
    if d == 12 {
      ghost var encodeTrace: seq<int>;
      b, encodeTrace := Encode(f,d);
      trace := trace + ST.Call(2,21,2) + encodeTrace;
      reveal CompressAndEncodeTrace();
      return;
    }
    var a := new T.I[256 as T.I];
    trace := trace + ST.Alloc(3,256) + ST.LoopBound(4,0) + ST.LoopBound(5,256);
    ghost var prefix := trace;
    CompressUpToZero(d);
    for i: T.I := 0 to 256
      modifies a
      invariant forall j: int :: 0 <= j < i as int ==> a[j] as int == S.Compress(T.Ints(f)[j],d as int)
      invariant trace == prefix + CompressUpTo(d,i as int)
    {
      CompressUpToStep(d,i as int);
      ghost var compressTrace: seq<int>;
      trace := trace + ST.LoopCheck(6,true,i as int) + ST.Read(7,0,i as int) + ST.Call(8,12,2);
      a[i], compressTrace := Compress(f[i],d);
      trace := trace + compressTrace + ST.Write(9,2,i as int);
    }
    trace := trace + ST.LoopCheck(6,false,256);
    assert T.Ints(a) == S.CompressedWords(T.Ints(f),d as int);
    ghost var encodeTrace: seq<int>;
    b, encodeTrace := Encode(a,d);
    trace := trace + ST.Call(10,21,2) + encodeTrace;
    Wipe(a);
    trace := trace + ST.Call(11,1,1) + WipeTrace(a.Length);
    reveal CompressAndEncodeTrace();
  }
  ghost function ExpandStep(d: T.I, i: int): seq<int>
    requires 1 <= d <= 11 && 0 <= i < 256
  { ST.LoopCheck(7,true,i) + ST.Read(8,0,i) + ST.Call(9,14,2) + DecompressTrace(d) + ST.Write(10,2,i) }
  opaque ghost function ExpandUpTo(d: T.I, n: nat): seq<int>
    requires 1 <= d <= 11 && n <= 256
  { if n == 0 then [] else ExpandUpTo(d,n-1) + ExpandStep(d,n-1) }
  lemma ExpandUpToZero(d: T.I)
    requires 1 <= d <= 11
    ensures ExpandUpTo(d,0) == []
  { reveal ExpandUpTo(); }
  lemma ExpandUpToStep(d: T.I, n: nat)
    requires 1 <= d <= 11 && n < 256
    ensures ExpandUpTo(d,n+1) == ExpandUpTo(d,n) + ExpandStep(d,n)
  { reveal ExpandUpTo(); }
  // The result variant of Decode is released: Decoded <==> the three guards below.
  ghost predicate DecodedVariant(d: T.I, length: int, first: int)
  { S.Width(d as int) && length == 32*(d as int) && !(d == 12 && first != 256) }
  lemma DecodeVariantLemma(bytes: seq<bv8>, d: T.I)
    ensures S.Decode(bytes,d as int).Decoded? <==> DecodedVariant(d,|bytes|,DecodeFirstInvalid(bytes,d as int))
  {
    reveal S.DecodedWords, S.DecodedWord;
    if S.Width(d as int) && |bytes| == 32*(d as int) {
      var w := S.DecodedWords(bytes,d as int);
      assert |w| == 256;
      if S.Canonical(w) { FirstInvalidIs(w,0,256); }
      if FirstInvalid(w) == 256 { assert forall j: int :: 0 <= j < 256 ==> 0 <= w[j] < 3329; }
    }
  }
  opaque ghost function DecodeAndDecompressTrace(d: T.I, length: int, first: int): seq<int>
    requires 0 <= first <= 256
  {
    ST.Call(1,25,2) + DecodeTrace(d,length,first) + ST.Branch(2,!DecodedVariant(d,length,first)) +
    (if !DecodedVariant(d,length,first) then [] else
      ST.Branch(3,d == 12) +
      (if d == 12 then [] else
        ST.Alloc(4,256) + ST.LoopBound(5,0) + ST.LoopBound(6,256) + ExpandUpTo(d,256) + ST.LoopCheck(7,false,256)
        + ST.Call(11,1,1) + WipeTrace(256)))
  }
  method {:isolate_assertions} DecodeAndDecompress(b: array<bv8>, d: T.I) returns (r: DecodeResult, ghost trace: seq<int>)
    requires T.JavaLength(b.Length)
    ensures r.Decoded? <==> S.Decode(T.Bytes(b),d as int).Decoded?
    ensures r.Decoded? ==> T.Canonical(r.words) && fresh(r.words) && T.Ints(r.words) == S.ExpandedWords(S.Decode(T.Bytes(b),d as int).words,d as int)
    ensures !r.Decoded? ==> Model(r) == S.Decode(T.Bytes(b),d as int)
    ensures T.Bytes(b) == old(T.Bytes(b))
    ensures trace == DecodeAndDecompressTrace(d,b.Length,DecodeFirstInvalid(T.Bytes(b),d as int))
  {
    var raw, rawTrace := Decode(b,d);
    DecodeVariantLemma(T.Bytes(b),d);
    trace := ST.Call(1,25,2) + rawTrace + ST.Branch(2,!raw.Decoded?);
    if !raw.Decoded? { r := raw; reveal DecodeAndDecompressTrace(); return; }
    trace := trace + ST.Branch(3,d == 12);
    if d == 12 {
      assert forall j: int :: 0 <= j < 256 ==> raw.words[j] as int == T.Ints(raw.words)[j];
      r := raw;
      reveal DecodeAndDecompressTrace();
      return;
    }
    var a := new T.I[256 as T.I];
    trace := trace + ST.Alloc(4,256) + ST.LoopBound(5,0) + ST.LoopBound(6,256);
    ghost var prefix := trace;
    ExpandUpToZero(d);
    for i: T.I := 0 to 256
      modifies a
      invariant forall j: int :: 0 <= j < i as int ==> a[j] as int == S.Decompress(T.Ints(raw.words)[j],d as int)
      invariant trace == prefix + ExpandUpTo(d,i as int)
    {
      ExpandUpToStep(d,i as int);
      assert raw.words[i] as int == T.Ints(raw.words)[i as int];
      ghost var decompressTrace: seq<int>;
      trace := trace + ST.LoopCheck(7,true,i as int) + ST.Read(8,0,i as int) + ST.Call(9,14,2);
      a[i], decompressTrace := Decompress(raw.words[i],d);
      trace := trace + decompressTrace + ST.Write(10,2,i as int);
    }
    trace := trace + ST.LoopCheck(7,false,256);
    assert T.Ints(a) == S.ExpandedWords(T.Ints(raw.words),d as int);
    Wipe(raw.words);
    trace := trace + ST.Call(11,1,1) + WipeTrace(raw.words.Length);
    r := Decoded(a);
    reveal DecodeAndDecompressTrace();
    return;
  }
}
