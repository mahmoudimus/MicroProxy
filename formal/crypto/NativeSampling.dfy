include "NativeCodec.dfy"
include "Sampling.dfy"
include "../source/SourceTrace.dfy"

// Source observations (ghost only; the delivered Java is unchanged).
//
// Every executable method returns a ghost seq<int> trace of SourceTrace events
// and proves it equal to a ghost trace function of PUBLIC values and of the
// explicitly RELEASED values below. Byte and coefficient contents never appear
// in a trace otherwise.
//
// Local call targets (Sampling = 1200 + id when called from another module):
//   IsPrefix 1, Cbd2 2, Feed 3.
// Calls out of this module use the callee's own namespace and trace function:
//   NativeCodec (1300 + id): Wipe 1301 + N.WipeTrace(length), Extract 1308 +
//   N.ExtractTrace(bits), PublicDiv 1310 + N.PublicDivTrace(), PublicMod 1311 +
//   N.PublicModTrace(); NativeField (1500 + id): ReduceOnce 1501 + its ghost trace.
//
// Array roles: input/primary coefficient array 0, byte array 1, Feed's fresh
// 256-word buffer 2, Feed's fresh partial result 3.
//
// Evaluation order: operands before operator, left to right; adjacent Ops of one
// statement coalesce. `a || b` / `a && b` record Branch(site, a) after a's events
// (and b's events only when a does not short-circuit). A while loop records, at
// every evaluation of its guard, the guard's events followed by
// LoopCheck(site, guard, off), `off` being the loop's progress variable.
//
// DECLASSIFICATION (released information, not hidden):
//   IsPrefix releases N.FirstInvalid(coefficients), the index of the first
//     coefficient outside [0,3329) (the length when there is none), and
//     FirstNegative(coefficients), whether that coefficient is negative (the
//     `a[i] < 0 ||` guard short-circuits), when the length is at most 256.
//   Feed releases what IsPrefix releases for `current`, and AcceptPattern(bytes):
//     for every 3-byte group k, whether its first and second 12-bit candidates
//     are below 3329. The rejection loop's iteration count, write addresses,
//     consumed length and result variant are functions of that pattern.
//   Cbd2 releases nothing: its trace is one constant.
module NativeSampling {
  import T = NativeTypes
  import C = CodecSpec
  import N = NativeCodec
  import F = NativeField
  import S = SamplingSpec
  import V = VerifiedSampling
  import ST = SourceTrace

  datatype FeedResult = InvalidPrefix | InvalidBlockLength |
    Full(coeffs: array<T.I>, consumed: T.I) | NeedMore(coeffs: array<T.I>, consumed: T.I)
  ghost function Model(r: FeedResult): S.FeedResult
    reads if r.Full? || r.NeedMore? then {r.coeffs} else {}
  {
    if r.InvalidPrefix? then S.InvalidPrefix else if r.InvalidBlockLength? then S.InvalidBlockLength
    else if r.Full? then S.Full(T.Ints(r.coeffs),r.consumed as int)
    else S.NeedMore(T.Ints(r.coeffs),r.consumed as int)
  }

  // ---------- IsPrefix: released first-invalid index and its sign ----------
  // Whether the first coefficient outside [0,3329) is negative (false when there is none).
  ghost function FirstNegative(f: seq<int>): bool
  { N.FirstInvalid(f) < |f| && f[N.FirstInvalid(f)] < 0 }
  ghost predicate PrefixValid(length: int, first: int)
  { length <= 256 && first == length }
  lemma PrefixValidIs(f: seq<int>)
    ensures S.Prefix(f) <==> PrefixValid(|f|,N.FirstInvalid(f))
  {
    if |f| <= 256 && N.FirstInvalid(f) < |f| {
      assert !(0 <= f[N.FirstInvalid(f)] < 3329);
    }
  }
  // Trace functions are written in accumulator form: `XAppend(t, ..)` is `t` followed by
  // the events of one loop iteration, associated exactly as the method appends them,
  // so each per-iteration proof is an unfolding rather than a sequence-associativity
  // argument. `t` is itself a trace of public events.
  ghost function PrefixAppend(t: seq<int>, i: int): seq<int>
  { t + ST.LoopCheck(4,true,i) + ST.Read(5,0,i) + ST.Branch(6,false) + ST.Read(7,0,i) + ST.Branch(8,false) }
  // The Through accumulators are opaque: callers instantiate them at literal sizes,
  // which an unfoldable definition would unroll.
  opaque ghost function PrefixThrough(t: seq<int>, n: nat): seq<int>
  { if n == 0 then t else PrefixAppend(PrefixThrough(t,n-1),n-1) }
  lemma PrefixThroughZero(t: seq<int>)
    ensures PrefixThrough(t,0) == t
  { reveal PrefixThrough(); }
  lemma PrefixThroughStep(t: seq<int>, n: nat)
    ensures PrefixThrough(t,n+1) == PrefixAppend(PrefixThrough(t,n),n)
  { reveal PrefixThrough(); }
  ghost function PrefixFailAppend(t: seq<int>, i: int, negative: bool): seq<int>
  { t + ST.LoopCheck(4,true,i) + ST.Read(5,0,i) + ST.Branch(6,negative) + (if negative then [] else ST.Read(7,0,i)) + ST.Branch(8,true) }
  // Released information: the trace is a function of the length, `first` and `negative` only.
  opaque ghost function IsPrefixTrace(length: int, first: int, negative: bool): seq<int>
    requires 0 <= first <= length
  {
    var t0 := ST.Branch(1,length > 256);
    if length > 256 then t0 else
    var t1 := PrefixThrough(t0 + ST.LoopBound(2,0) + ST.LoopBound(3,length),first);
    if first == length then t1 + ST.LoopCheck(4,false,length) else PrefixFailAppend(t1,first,negative)
  }
  method IsPrefix(a: array<T.I>) returns(ok: bool, ghost trace: seq<int>)
    requires T.JavaLength(a.Length)
    ensures ok == S.Prefix(T.Ints(a))
    ensures trace == IsPrefixTrace(a.Length,N.FirstInvalid(T.Ints(a)),FirstNegative(T.Ints(a)))
  {
    var size: T.I := a.Length as T.I;
    trace := ST.Branch(1,size > 256);
    if size > 256 { ok := false; reveal IsPrefixTrace(); return; }
    ghost var f := T.Ints(a);
    trace := trace + ST.LoopBound(2,0) + ST.LoopBound(3,size as int);
    ghost var prefix := trace;
    PrefixThroughZero(prefix);
    for i: T.I := 0 to size
      invariant forall j: int :: 0 <= j < i as int ==> 0 <= a[j] < 3329
      invariant trace == PrefixThrough(prefix,i as int)
    {
      PrefixThroughStep(prefix,i as int);
      trace := trace + ST.LoopCheck(4,true,i as int) + ST.Read(5,0,i as int) + ST.Branch(6,a[i] < 0)
        + (if a[i] < 0 then [] else ST.Read(7,0,i as int)) + ST.Branch(8,a[i] < 0 || a[i] >= 3329);
      if a[i] < 0 || a[i] >= 3329 {
        assert T.Ints(a)[i as int] == a[i] as int;
        N.FirstInvalidIs(f,0,i as int);
        ok := false;
        reveal IsPrefixTrace();
        return;
      }
    }
    trace := trace + ST.LoopCheck(4,false,size as int);
    N.FirstInvalidIs(f,0,size as int);
    ok := true;
    reveal IsPrefixTrace();
    return;
  }

  // ---------- Cbd2: one constant trace ----------
  ghost function CbdAppend(t: seq<int>, i: int): seq<int>
  {
    t + ST.LoopCheck(4,true,i) + ST.Call(5,1310,2) + N.PublicDivTrace() + ST.Read(6,1,i/2)
    + ST.Call(7,1311,2) + N.PublicModTrace() + ST.Ops(0,0,1,0,0,0,0)
    + ST.Call(8,1308,3) + N.ExtractTrace(1) + ST.Ops(1,0,0,0,0,0,0) + ST.Call(9,1308,3) + N.ExtractTrace(1) + ST.Ops(1,0,0,0,0,0,0)
    + ST.Ops(1,0,0,0,0,0,0) + ST.Call(10,1308,3) + N.ExtractTrace(1) + ST.Ops(1,0,0,0,0,0,0) + ST.Call(11,1308,3) + N.ExtractTrace(1) + ST.Ops(1,0,0,0,0,0,0)
    + ST.Ops(1,1,0,0,0,0,0) + ST.Call(12,1501,1) + ST.Ops(1,2,1,0,0,1,1) + ST.Write(13,0,i)
  }
  opaque ghost function CbdThrough(t: seq<int>, n: nat): seq<int>
  { if n == 0 then t else CbdAppend(CbdThrough(t,n-1),n-1) }
  lemma CbdThroughZero(t: seq<int>)
    ensures CbdThrough(t,0) == t
  { reveal CbdThrough(); }
  lemma CbdThroughStep(t: seq<int>, n: nat)
    ensures CbdThrough(t,n+1) == CbdAppend(CbdThrough(t,n),n)
  { reveal CbdThrough(); }
  opaque ghost function Cbd2Trace(): seq<int>
  { CbdThrough(ST.Alloc(1,256) + ST.LoopBound(2,0) + ST.LoopBound(3,256),256) + ST.LoopCheck(4,false,256) }
  method Cbd2(b: array<bv8>) returns(f: array<T.I>, ghost trace: seq<int>)
    requires b.Length == 128
    ensures fresh(f) && T.Canonical(f) && T.Ints(f) == S.Cbd2(T.Bytes(b))
    ensures T.Bytes(b) == old(T.Bytes(b))
    ensures trace == Cbd2Trace()
  {
    f := new T.I[256 as T.I];
    trace := ST.Alloc(1,256) + ST.LoopBound(2,0) + ST.LoopBound(3,256);
    ghost var prefix := trace;
    CbdThroughZero(prefix);
    for i: T.I := 0 to 256
      modifies f
      invariant forall k: int :: 0 <= k < i as int ==> f[k] as int == S.CbdWord(T.Bytes(b),k)
      invariant trace == CbdThrough(prefix,i as int)
    {
      CbdThroughStep(prefix,i as int);
      trace := trace + ST.LoopCheck(4,true,i as int);
      var x: T.L := b[N.PublicDiv(i,2)] as T.L;
      trace := trace + ST.Call(5,1310,2) + N.PublicDivTrace() + ST.Read(6,1,N.PublicDiv(i,2) as int);
      var j: T.I := 4*N.PublicMod(i,2);
      trace := trace + ST.Call(7,1311,2) + N.PublicModTrace() + ST.Ops(0,0,1,0,0,0,0);
      var low := N.Extract(x,j,1) + N.Extract(x,j+1,1);
      trace := trace + ST.Call(8,1308,3) + N.ExtractTrace(1) + ST.Ops(1,0,0,0,0,0,0) + ST.Call(9,1308,3) + N.ExtractTrace(1) + ST.Ops(1,0,0,0,0,0,0);
      var high := N.Extract(x,j+2,1) + N.Extract(x,j+3,1);
      trace := trace + ST.Ops(1,0,0,0,0,0,0) + ST.Call(10,1308,3) + N.ExtractTrace(1) + ST.Ops(1,0,0,0,0,0,0) + ST.Call(11,1308,3) + N.ExtractTrace(1) + ST.Ops(1,0,0,0,0,0,0);
      assert N.Power(j as int) == C.Pow2(j as int);
      assert N.Power(j as int+1) == C.Pow2(j as int+1);
      assert N.Power(j as int+2) == C.Pow2(j as int+2);
      assert N.Power(j as int+3) == C.Pow2(j as int+3);
      ghost var ft: seq<int>;
      f[i], ft := F.ReduceOnce(3329+low-high);
      trace := trace + ST.Ops(1,1,0,0,0,0,0) + ST.Call(12,1501,1) + ft + ST.Write(13,0,i as int);
      assert (3329+low-high)%3329 == (low-high)%3329;
    }
    trace := trace + ST.LoopCheck(4,false,256);
    reveal Cbd2Trace();
  }

  // ---------- Feed: released acceptance pattern ----------
  // For each 3-byte group k: [First(bytes,3k) < 3329, Second(bytes,3k) < 3329].
  ghost function AcceptPattern(bytes: seq<bv8>): seq<bool>
    ensures |AcceptPattern(bytes)| == 2*(|bytes|/3)
  {
    seq(2*(|bytes|/3), k requires 0 <= k < 2*(|bytes|/3) =>
      if k%2 == 0 then S.First(bytes,3*(k/2)) < 3329 else S.Second(bytes,3*(k/2)) < 3329)
  }
  lemma PatternAt(bytes: seq<bv8>, k: int)
    requires 0 <= k && 3*k+3 <= |bytes|
    ensures 2*k+1 < |AcceptPattern(bytes)|
    ensures AcceptPattern(bytes)[2*k] == (S.First(bytes,3*k) < 3329)
    ensures AcceptPattern(bytes)[2*k+1] == (S.Second(bytes,3*k) < 3329)
  {
    assert (2*k)/2 == k && (2*k)%2 == 0;
    assert (2*k+1)/2 == k && (2*k+1)%2 == 1;
  }
  // The two 12-bit candidates of a group, as Feed computes them (proved apart from
  // Feed's trace terms).
  lemma Candidates(bytes: seq<bv8>, off: int)
    requires 0 <= off && off+3 <= |bytes|
    ensures (bytes[off] as int)+256*(N.Extract(bytes[off+1] as T.L,0,4) as int) == S.First(bytes,off)
    ensures (N.Extract(bytes[off+1] as T.L,4,4) as int)+16*(bytes[off+2] as int) == S.Second(bytes,off)
  {
    assert N.Power(0) == 1 && N.Power(4) == 16;
  }
  // Coefficient count after one group, given its two acceptance bits.
  ghost function Next(used: int, ax: bool, ay: bool): int
  { var u1 := if ax then used+1 else used; if u1 < 256 && ay then u1+1 else u1 }
  // One iteration of Feed's loop, in three opaque parts (each revealed only where it
  // is matched against the method's packets): the guard check, both candidate
  // computations and the first acceptance branch; the first write; the second
  // acceptance branch, its write and the offset update.
  opaque ghost function FeedHead(t: seq<int>, off: int, ax: bool): seq<int>
  {
    t + ST.Branch(11,true) + ST.LoopCheck(12,true,off)
    + ST.Read(13,1,off) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(14,1,off+1) + ST.Call(15,1308,3) + N.ExtractTrace(4) + ST.Ops(1,0,1,0,0,0,0)
    + ST.Ops(1,0,0,0,0,0,0) + ST.Read(16,1,off+1) + ST.Call(17,1308,3) + N.ExtractTrace(4) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(18,1,off+2) + ST.Ops(1,0,1,0,0,0,0)
    + ST.Branch(19,ax)
  }
  opaque ghost function FeedAcceptFirst(t: seq<int>, used: int, ax: bool): seq<int>
  { if ax then t + ST.Write(20,2,used) + ST.Ops(1,0,0,0,0,0,0) else t }
  opaque ghost function FeedAcceptSecond(t: seq<int>, used: int, ay: bool): seq<int>
  {
    var t1 := t + ST.Branch(21,used < 256) + ST.Branch(22,used < 256 && ay);
    (if used < 256 && ay then t1 + ST.Write(23,2,used) + ST.Ops(1,0,0,0,0,0,0) else t1) + ST.Ops(1,0,0,0,0,0,0)
  }
  ghost function FeedAppend(t: seq<int>, k: int, used: int, ax: bool, ay: bool): seq<int>
  { FeedAcceptSecond(FeedAcceptFirst(FeedHead(t,3*k,ax),used,ax),if ax then used+1 else used,ay) }
  ghost function CopyAppend(t: seq<int>, i: int): seq<int>
  { t + ST.LoopCheck(8,true,i) + ST.Read(9,0,i) + ST.Write(10,2,i) }
  opaque ghost function CopyThrough(t: seq<int>, n: nat): seq<int>
  { if n == 0 then t else CopyAppend(CopyThrough(t,n-1),n-1) }
  lemma CopyThroughZero(t: seq<int>)
    ensures CopyThrough(t,0) == t
  { reveal CopyThrough(); }
  lemma CopyThroughStep(t: seq<int>, n: nat)
    ensures CopyThrough(t,n+1) == CopyAppend(CopyThrough(t,n),n)
  { reveal CopyThrough(); }
  ghost function PartialAppend(t: seq<int>, i: int): seq<int>
  { t + ST.LoopCheck(28,true,i) + ST.Read(29,2,i) + ST.Write(30,3,i) }
  opaque ghost function PartialThrough(t: seq<int>, n: nat): seq<int>
  { if n == 0 then t else PartialAppend(PartialThrough(t,n-1),n-1) }
  lemma PartialThroughZero(t: seq<int>)
    ensures PartialThrough(t,0) == t
  { reveal PartialThrough(); }
  lemma PartialThroughStep(t: seq<int>, n: nat)
    ensures PartialThrough(t,n+1) == PartialAppend(PartialThrough(t,n),n)
  { reveal PartialThrough(); }
  // The loop's false guard check and everything after the loop.
  ghost function FeedExitAppend(t: seq<int>, k: int, used: nat): seq<int>
  {
    var t1 := t + ST.Branch(11,used < 256) + ST.LoopCheck(12,false,3*k) + ST.Branch(24,used == 256);
    if used == 256 then t1 else
    PartialThrough(t1 + ST.Alloc(25,used) + ST.LoopBound(26,0) + ST.LoopBound(27,used),used)
    + ST.LoopCheck(28,false,used) + ST.Call(31,1301,1) + N.WipeTrace(256)
  }
  // `t` followed by the rest of Feed from group k with `used` coefficients, as a
  // function of the pattern. Opaque: callers instantiate it at literal lengths.
  opaque ghost function FeedFrom(t: seq<int>, pattern: seq<bool>, n: int, k: int, used: nat): seq<int>
    requires 0 <= k <= n && |pattern| == 2*n
    decreases n-k
  {
    if used < 256 && k < n then
      FeedFrom(FeedAppend(t,k,used,pattern[2*k],pattern[2*k+1]),pattern,n,k+1,Next(used,pattern[2*k],pattern[2*k+1]))
    else FeedExitAppend(t,k,used)
  }
  lemma FeedFromUnfold(t: seq<int>, pattern: seq<bool>, n: int, k: int, used: nat)
    requires 0 <= k <= n && |pattern| == 2*n
    ensures used < 256 && k < n ==> (FeedFrom(t,pattern,n,k,used) ==
      FeedFrom(FeedAppend(t,k,used,pattern[2*k],pattern[2*k+1]),pattern,n,k+1,Next(used,pattern[2*k],pattern[2*k+1])))
    ensures !(used < 256 && k < n) ==> FeedFrom(t,pattern,n,k,used) == FeedExitAppend(t,k,used)
  { reveal FeedFrom(); }
  // Opaque: callers pass literal lengths. `first`, `negative` and `pattern` are released.
  opaque ghost function FeedTrace(length: int, first: int, negative: bool, size: int, pattern: seq<bool>): seq<int>
    requires 0 <= first <= length && 0 <= size && |pattern| == 2*(size/3)
  {
    var t1 := ST.Call(1,1,1) + IsPrefixTrace(length,first,negative) + ST.Branch(2,!PrefixValid(length,first));
    if !PrefixValid(length,first) then t1 else
    var t2 := t1 + ST.Call(3,1311,2) + N.PublicModTrace() + ST.Branch(4,size%3 != 0);
    if size%3 != 0 then t2 else
    var t3 := CopyThrough(t2 + ST.Alloc(5,256) + ST.LoopBound(6,0) + ST.LoopBound(7,length),length) + ST.LoopCheck(8,false,length);
    FeedFrom(t3,pattern,size/3,0,length)
  }
  method {:isolate_assertions} Feed(current: array<T.I>, b: array<bv8>) returns(r: FeedResult, ghost trace: seq<int>)
    requires T.JavaLength(current.Length) && T.JavaLength(b.Length)
    ensures Model(r) == S.Feed(T.Ints(current),T.Bytes(b))
    ensures r.Full? || r.NeedMore? ==> fresh(r.coeffs) && S.Prefix(T.Ints(r.coeffs))
    ensures r.Full? ==> r.coeffs.Length == 256
    ensures r.NeedMore? ==> r.coeffs.Length < 256 && r.consumed as int == b.Length
    ensures r.Full? || r.NeedMore? ==> 0 <= r.consumed as int <= b.Length && r.consumed%3 == 0
    ensures r.Full? || r.NeedMore? ==> T.Ints(r.coeffs) == S.Limit(T.Ints(current)+S.Accepted(T.Bytes(b),0))
    ensures T.Ints(current) == old(T.Ints(current)) && T.Bytes(b) == old(T.Bytes(b))
    ensures trace == FeedTrace(current.Length,N.FirstInvalid(T.Ints(current)),FirstNegative(T.Ints(current)),b.Length,AcceptPattern(T.Bytes(b)))
  {
    var valid, prefixTrace := IsPrefix(current);
    trace := ST.Call(1,1,1) + prefixTrace + ST.Branch(2,!valid);
    PrefixValidIs(T.Ints(current));
    if !valid { r := InvalidPrefix; reveal FeedTrace(); return; }
    var size: T.I := b.Length as T.I;
    trace := trace + ST.Call(3,1311,2) + N.PublicModTrace() + ST.Branch(4,N.PublicMod(size,3) != 0);
    if N.PublicMod(size,3) != 0 { r := InvalidBlockLength; reveal FeedTrace(); return; }
    ghost var initial := T.Ints(current);
    ghost var bytes := T.Bytes(b);
    ghost var pattern := AcceptPattern(bytes);
    ghost var n: int := size as int/3;
    V.AcceptedOrder(initial,bytes,0);
    var a := new T.I[256 as T.I];
    var used: T.I := current.Length as T.I;
    trace := trace + ST.Alloc(5,256) + ST.LoopBound(6,0) + ST.LoopBound(7,used as int);
    ghost var copyPrefix := trace;
    CopyThroughZero(copyPrefix);
    for i: T.I := 0 to used
      modifies a
      invariant forall j: int :: 0 <= j < i as int ==> a[j] == current[j]
      invariant trace == CopyThrough(copyPrefix,i as int)
    {
      CopyThroughStep(copyPrefix,i as int);
      trace := trace + ST.LoopCheck(8,true,i as int) + ST.Read(9,0,i as int) + ST.Write(10,2,i as int);
      a[i] := current[i];
    }
    trace := trace + ST.LoopCheck(8,false,used as int);
    assert T.Ints(a)[..used as int] == initial;
    var off: T.I := 0;
    ghost var goal := FeedFrom(trace,pattern,n,0,used as int);
    while used < 256 && off < size
      modifies a
      invariant 0 <= used <= 256
      invariant S.Prefix(T.Ints(a)[..used as int])
      invariant 0 <= off <= size && off%3 == 0
      invariant S.Run(T.Ints(a)[..used as int],bytes,off as int) == S.Feed(initial,bytes)
      invariant FeedFrom(trace,pattern,n,off as int/3,used as int) == goal
      decreases size-off
    {
      ghost var k: int := off as int/3;
      assert off as int == 3*k;
      ghost var usedBefore: int := used as int;
      ghost var traceBefore := trace;
      FeedFromUnfold(trace,pattern,n,k,usedBefore);
      PatternAt(bytes,k);
      ghost var ax := pattern[2*k];
      ghost var ay := pattern[2*k+1];
      trace := trace + ST.Branch(11,used < 256) + ST.LoopCheck(12,true,off as int);
      ghost var before := T.Ints(a)[..used as int];
      V.RunStep(before,bytes,off as int);
      var x: T.I := (b[off] as T.I)+256*N.Extract(b[off+1] as T.L,0,4);
      trace := trace + ST.Read(13,1,off as int) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(14,1,(off+1) as int) + ST.Call(15,1308,3) + N.ExtractTrace(4) + ST.Ops(1,0,1,0,0,0,0);
      var y: T.I := N.Extract(b[off+1] as T.L,4,4)+16*(b[off+2] as T.I);
      trace := trace + ST.Ops(1,0,0,0,0,0,0) + ST.Read(16,1,(off+1) as int) + ST.Call(17,1308,3) + N.ExtractTrace(4) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(18,1,(off+2) as int) + ST.Ops(1,0,1,0,0,0,0);
      assert x as int == S.First(bytes,off as int) && y as int == S.Second(bytes,off as int) by {
        Candidates(bytes,off as int);
        assert b[off] == bytes[off as int] && b[off+1] == bytes[off as int+1] && b[off+2] == bytes[off as int+2];
      }
      assert ax == (x < 3329) && ay == (y < 3329);
      trace := trace + ST.Branch(19,x < 3329);
      assert trace == FeedHead(traceBefore,3*k,ax) by { reveal FeedHead(); }
      ghost var tHead := trace;
      if x < 3329 {
        assert x < 3329;
        trace := trace + ST.Write(20,2,used as int) + ST.Ops(1,0,0,0,0,0,0);
        a[used] := x; used := used+1;
        assert T.Ints(a)[..used as int] == before+[x as int];
      }
      assert T.Ints(a)[..used as int] == S.Accept(before,x as int);
      assert trace == FeedAcceptFirst(tHead,usedBefore,ax) by { reveal FeedAcceptFirst(); }
      ghost var tFirst := trace;
      ghost var u1: int := used as int;
      ghost var middle := T.Ints(a)[..used as int];
      trace := trace + ST.Branch(21,used < 256) + ST.Branch(22,used < 256 && y < 3329);
      if used < 256 && y < 3329 {
        trace := trace + ST.Write(23,2,used as int) + ST.Ops(1,0,0,0,0,0,0);
        a[used] := y; used := used+1;
        assert T.Ints(a)[..used as int] == middle+[y as int];
      }
      assert used <= 256;
      assert T.Ints(a)[..used as int] == S.Pair(before,bytes,off as int);
      off := off+3;
      trace := trace + ST.Ops(1,0,0,0,0,0,0);
      assert off <= size;
      assert used as int == Next(usedBefore,ax,ay);
      assert trace == FeedAcceptSecond(tFirst,u1,ay) by { reveal FeedAcceptSecond(); }
      assert trace == FeedAppend(traceBefore,k,usedBefore,ax,ay);
      assert off as int/3 == k+1;
    }
    ghost var kEnd: int := off as int/3;
    assert off as int == 3*kEnd;
    assert (kEnd < n) == (off < size);
    FeedFromUnfold(trace,pattern,n,kEnd,used as int);
    ghost var traceExit := trace;
    trace := trace + ST.Branch(11,used < 256) + ST.LoopCheck(12,false,off as int);
    V.RunDone(T.Ints(a)[..used as int],bytes,off as int);
    trace := trace + ST.Branch(24,used == 256);
    if used == 256 {
      assert trace == FeedExitAppend(traceExit,kEnd,used as int);
      r := Full(a,off);
      reveal FeedTrace();
      return;
    }
    var partial := new T.I[used];
    trace := trace + ST.Alloc(25,used as int) + ST.LoopBound(26,0) + ST.LoopBound(27,used as int);
    ghost var partialPrefix := trace;
    PartialThroughZero(partialPrefix);
    for i: T.I := 0 to used
      modifies partial
      invariant forall j: int :: 0 <= j < i as int ==> partial[j] == a[j]
      invariant trace == PartialThrough(partialPrefix,i as int)
    {
      PartialThroughStep(partialPrefix,i as int);
      trace := trace + ST.LoopCheck(28,true,i as int) + ST.Read(29,2,i as int) + ST.Write(30,3,i as int);
      partial[i] := a[i];
    }
    trace := trace + ST.LoopCheck(28,false,used as int);
    assert T.Ints(partial) == T.Ints(a)[..used as int];
    N.Wipe(a);
    trace := trace + ST.Call(31,1301,1) + N.WipeTrace(a.Length);
    assert trace == FeedExitAppend(traceExit,kEnd,used as int);
    r := NeedMore(partial,off);
    reveal FeedTrace();
    return;
  }
}
