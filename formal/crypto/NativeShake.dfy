include "NativeKeccak.dfy"
include "SpongeSpec.dfy"
include "../source/SourceTrace.dfy"

module NativeShake {
  import T = NativeTypes
  import S = SpongeSpec
  import K = NativeKeccak
  import P = KeccakSpec
  import ST = SourceTrace

  // Source observations. Local call targets: XorByte 1, Permute 2, AbsorbOne 3,
  // Update 4, Start 5, Next 6, Read 7, Destroy 8, Sponge constructor 10,
  // XorWord 11. Calls into NativeKeccak use the joint-map namespace 1000+local
  // (SetLane 1010, Wipe 1012, PermuteScratch 1017, NewOffsets 1019,
  // NewSources 1021). Array roles: lanes 0, input 5, output 6. Scalar fields
  // (rate, position, squeezing) are public sponge configuration/phase and are
  // not memory observations; every branch on them is. Every trace is a
  // function of public values only: rate, phase, position and lengths.

  function XorWord(word: bv64, at: T.I, value: bv8): bv64
    requires 0 <= at < 200
    ensures XorWord(word,at,value) == word ^ ((value as bv64) << (8*((at as int)%8)))
  { word ^ ((value as bv64) << (8*(at%8))) }

  ghost function XorWordTrace(): seq<int>
  { ST.Ops(0,0,1,0,1,1,1) }

  ghost function XorByteTrace(at: T.I): seq<int>
    requires 0 <= at < 200
  { ST.Ops(0,0,0,1,0,0,0) + ST.Read(1,0,(at/8) as int)
    + ST.Call(2,11,3) + XorWordTrace()
    + ST.Call(3,1010,3) + K.SetLaneTrace(at/8) }

  ghost function SpongePermuteTrace(): seq<int>
  { ST.Call(1,1017,5) + K.PermuteScratchTrace() }

  ghost function AbsorbOneTrace(position: T.I, rate: T.I): seq<int>
    requires 0 <= position < 200
  { ST.Call(1,1,2) + XorByteTrace(position)
    + ST.Ops(1,0,0,0,0,0,0) + ST.Branch(2, position as int+1 == rate as int)
    + (if position as int+1 == rate as int then ST.Call(3,2,0) + SpongePermuteTrace()
       else ST.Ops(1,0,0,0,0,0,0)) }

  // Public absorbing position after one byte.
  ghost function AbsorbNext(position: int, rate: int): int
  { if position+1 == rate then 0 else position+1 }

  ghost function AbsorbPosition(position: int, rate: int, n: nat): int
  { if n == 0 then position else AbsorbNext(AbsorbPosition(position,rate,n-1),rate) }

  lemma AbsorbPositionBound(position: int, rate: int, n: nat)
    requires 0 <= position < rate <= 200
    ensures 0 <= AbsorbPosition(position,rate,n) < rate
  { if n > 0 { AbsorbPositionBound(position,rate,n-1); } }

  ghost function UpdateStep(position: int, rate: int, offset: int, i: int): seq<int>
    requires 0 <= position < 200 && 0 < rate <= 200
  { ST.LoopCheck(5,true,i) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(6,5,offset+i)
    + ST.Call(7,3,1) + AbsorbOneTrace(position as T.I, rate as T.I) }

  ghost function UpdateUpTo(position: int, rate: int, offset: int, n: nat): seq<int>
    requires 0 <= position < rate <= 200
  { if n == 0 then [] else
      AbsorbPositionBound(position,rate,n-1);
      UpdateUpTo(position,rate,offset,n-1) + UpdateStep(AbsorbPosition(position,rate,n-1),rate,offset,n-1) }

  ghost function UpdateBoundsTrace(offset: int, size: int, length: int): seq<int>
  { if offset < 0 || offset > size || length < 0 then [] else ST.Ops(0,1,0,0,0,0,0) }

  ghost predicate UpdateRejects(offset: int, size: int, length: int)
  { offset < 0 || offset > size || length < 0 || length > size-offset }

  ghost function UpdateTrace(squeezing: bool, position: int, rate: int, size: int, offset: int, length: int): seq<int>
    requires !squeezing ==> 0 <= position < rate <= 200
  { ST.Branch(1,squeezing) +
    (if squeezing then [] else
      UpdateBoundsTrace(offset,size,length) + ST.Branch(2,UpdateRejects(offset,size,length)) +
      (if UpdateRejects(offset,size,length) then [] else
        ST.LoopBound(3,0) + ST.LoopBound(4,length) + UpdateUpTo(position,rate,offset,length)
        + ST.LoopCheck(5,false,length))) }

  ghost function StartTrace(squeezing: bool, position: T.I, rate: T.I): seq<int>
    requires !squeezing ==> 0 <= position < 200 && 0 < rate <= 200
  { ST.Branch(1,!squeezing) +
    (if squeezing then [] else
      ST.Call(2,1,2) + XorByteTrace(position) + ST.Ops(0,1,0,0,0,0,0)
      + ST.Call(3,1,2) + XorByteTrace(rate-1) + ST.Call(4,2,0) + SpongePermuteTrace()) }

  // Public squeezing position after one byte.
  ghost function NextPosition(position: int, rate: int): int
  { (if position == rate then 0 else position)+1 }

  ghost function NextTrace(position: int, rate: int): seq<int>
    requires 0 <= position <= rate <= 200
  { var p := if position == rate then 0 else position;
    ST.Branch(1,position == rate) + (if position == rate then ST.Call(2,2,0) + SpongePermuteTrace() else [])
    + ST.Ops(0,0,0,1,0,0,0) + ST.Read(3,0,p/8) + ST.Ops(0,0,1,0,1,1,1) + ST.Ops(1,0,0,0,0,0,0) }

  ghost function SqueezePosition(position: int, rate: int, n: nat): int
  { if n == 0 then position else NextPosition(SqueezePosition(position,rate,n-1),rate) }

  lemma SqueezePositionBound(position: int, rate: int, n: nat)
    requires 0 <= position <= rate <= 200 && 0 < rate
    ensures 0 <= SqueezePosition(position,rate,n) <= rate
  { if n > 0 { SqueezePositionBound(position,rate,n-1); } }

  ghost function ReadStep(position: int, rate: int, i: int): seq<int>
    requires 0 <= position <= rate <= 200
  { ST.LoopCheck(4,true,i) + ST.Call(5,6,0) + NextTrace(position,rate) + ST.Write(6,6,i) }

  ghost function ReadUpTo(position: int, rate: int, n: nat): seq<int>
    requires 0 <= position <= rate <= 200 && 0 < rate
  { if n == 0 then [] else
      SqueezePositionBound(position,rate,n-1);
      ReadUpTo(position,rate,n-1) + ReadStep(SqueezePosition(position,rate,n-1),rate,n-1) }

  // Position at which squeezing starts after Start().
  ghost function StartedPosition(squeezing: bool, position: int): int
  { if squeezing then position else 0 }

  ghost function ReadTrace(squeezing: bool, position: T.I, rate: T.I, length: int): seq<int>
    requires 0 < rate <= 200 && (if squeezing then 0 <= position <= rate else 0 <= position < rate) && 0 <= length
  { ST.Call(1,5,0) + StartTrace(squeezing,position,rate)
    + ST.LoopBound(2,0) + ST.LoopBound(3,length)
    + ReadUpTo(StartedPosition(squeezing,position as int),rate as int,length) + ST.LoopCheck(4,false,length) }

  ghost function DestroyTrace(): seq<int>
  { ST.Call(1,1012,1) + K.WipeTrace(25) + ST.Call(2,1012,1) + K.WipeTrace(25)
    + ST.Call(3,1012,1) + K.WipeTrace(5) }

  ghost function ClearStep(i: int): seq<int>
  { ST.LoopCheck(8,true,i) + ST.Write(9,0,i) }

  ghost function ClearUpTo(n: nat): seq<int>
  { if n == 0 then [] else ClearUpTo(n-1) + ClearStep(n-1) }

  ghost function ConstructTrace(): seq<int>
  { ST.Call(1,1019,0) + K.NewOffsetsTrace() + ST.Call(2,1021,0) + K.NewSourcesTrace()
    + ST.Alloc(3,25) + ST.Alloc(4,25) + ST.Alloc(5,5)
    + ST.LoopBound(6,0) + ST.LoopBound(7,25) + ClearUpTo(25) + ST.LoopCheck(8,false,25) }

  // Opaque: callers such as NativeMlKem pass literal sizes, and an unfoldable summary would be
  // unrolled over every byte at each call site.
  opaque ghost function XofTrace(rate: T.I, size: int, length: int): seq<int>
    requires S.ValidRate(rate as int) && 0 <= size && 0 <= length
  { AbsorbPositionBound(0,rate as int,size);
    ST.Call(1,10,1) + ConstructTrace()
    + ST.Call(2,4,3) + UpdateTrace(false,0,rate as int,size,0,size)
    + ST.Alloc(3,length)
    + ST.Call(4,7,1) + ReadTrace(false,AbsorbPosition(0,rate as int,size) as T.I,rate,length)
    + ST.Call(5,8,0) + DestroyTrace() }

  method {:isolate_assertions} Xof(rate: T.I, input: array<bv8>, length: T.I) returns(output: array<bv8>, ghost trace: seq<int>)
    requires S.ValidRate(rate as int) && T.JavaLength(input.Length) && 0 <= length
    ensures fresh(output) && output.Length == length as int
    ensures output[..] == S.Xof(rate as int,input[..],length as int)
    ensures trace == XofTrace(rate,input.Length,length as int)
  {
    reveal XofTrace();
    var sponge := new Sponge(rate);
    trace := ST.Call(1,10,1) + sponge.constructTrace;
    ghost var before := sponge.Model();
    ghost var bytes := input[..];
    assert before == S.Initial(rate as int);
    var size: T.I := input.Length as T.I;
    assert size as int == input.Length;
    var status, updateTrace := sponge.Update(input,0,size);
    trace := trace + ST.Call(2,4,3) + updateTrace;
    assert status == 0;
    assert input[..] == bytes;
    assert sponge.Model() == S.Absorb(before,input[0..size as int]);
    assert input[0..size as int] == input[..];
    assert sponge.Model() == S.Absorb(S.Initial(rate as int),input[..]);
    ghost var absorbed := sponge.position;
    assert absorbed as int == AbsorbPosition(0,rate as int,input.Length);
    trace := trace + ST.Alloc(3,length as int);
    output := new bv8[length];
    ghost var readTrace: seq<int>;
    readTrace := sponge.Read(output);
    trace := trace + ST.Call(4,7,1) + readTrace;
    assert output[..] == S.Read(S.Absorb(S.Initial(rate as int),input[..]),length as int).bytes;
    assert output[..] == S.Xof(rate as int,input[..],length as int);
    ghost var result := output[..];
    ghost var destroyTrace: seq<int>;
    destroyTrace := sponge.Destroy();
    trace := trace + ST.Call(5,8,0) + destroyTrace;
    assert output[..] == result;
  }

  // The Java facade owns this instance exclusively. State snapshots/contracts
  // are ghost; byte/long arrays and bounded native indices are executable.
  class Sponge {
    const lanes: array<bv64>
    const scratch: array<bv64>
    const parity: array<bv64>
    const offsets: array<T.I>
    const sources: array<T.I>
    const rate: T.I
    var position: T.I
    var squeezing: bool
    ghost var constructTrace: seq<int>

    ghost function Model(): S.State
      reads this,lanes
    { S.State(lanes[..],rate as int,position as int,squeezing) }
    ghost predicate Valid()
      reads this,lanes,offsets,sources
    {
      lanes.Length == 25 && scratch.Length == 25 && parity.Length == 5 && offsets.Length == 25 && sources.Length == 25 &&
      lanes != scratch && lanes != parity && scratch != parity &&
      (offsets as object) != (lanes as object) && (offsets as object) != (scratch as object) && (offsets as object) != (parity as object) &&
      (forall i: int :: 0 <= i < 25 ==> 0 <= offsets[i] < 64 && offsets[i] as int == P.Offsets()[i]%64) &&
      (sources as object) != (lanes as object) && (sources as object) != (scratch as object) && (sources as object) != (parity as object) &&
      (forall i: int :: 0 <= i < 25 ==> 0 <= sources[i] < 25 && sources[i] as int == ((i%5)+3*(i/5))%5+5*(i%5)) &&
      S.Valid(Model())
    }

    constructor(r: T.I)
      requires S.ValidRate(r as int)
      ensures Valid() && Model() == S.Initial(r as int)
      ensures fresh(lanes) && fresh(scratch) && fresh(parity) && fresh(offsets) && fresh(sources)
      ensures constructTrace == ConstructTrace()
    {
      var table, tableTrace := K.NewOffsets(); var indexTable, indexTableTrace := K.NewSources();
      ghost var t := ST.Call(1,1019,0) + tableTrace + ST.Call(2,1021,0) + indexTableTrace
        + ST.Alloc(3,25) + ST.Alloc(4,25) + ST.Alloc(5,5);
      lanes := new bv64[25];
      scratch := new bv64[25]; parity := new bv64[5]; offsets := table; sources := indexTable;
      rate := r; position := 0; squeezing := false;
      new;
      t := t + ST.LoopBound(6,0) + ST.LoopBound(7,25);
      ghost var prefix := t;
      for i: T.I := 0 to 25
        modifies lanes
        invariant forall k: int :: 0 <= k < i as int ==> lanes[k] == 0
        invariant t == prefix + ClearUpTo(i as int)
      { t := t + ClearStep(i as int); lanes[i] := 0; }
      t := t + ST.LoopCheck(8,false,25);
      constructTrace := t;
    }

    method {:isolate_assertions} XorByte(at: T.I, value: bv8) returns(ghost trace: seq<int>)
      requires lanes.Length == 25 && 0 <= at < 200
      modifies lanes
      ensures lanes[..] == S.XorByte(old(lanes[..]),at as int,value)
      ensures trace == XorByteTrace(at)
    {
      ghost var before := lanes[..];
      var j: T.I := at/8;
      trace := ST.Ops(0,0,0,1,0,0,0) + ST.Read(1,0,j as int);
      var updated := XorWord(lanes[j],at,value);
      trace := trace + ST.Call(2,11,3) + XorWordTrace();
      ghost var setLaneTrace: seq<int>;
      setLaneTrace := K.SetLane(lanes,j,updated);
      trace := trace + ST.Call(3,1010,3) + setLaneTrace;
      assert j as int == (at as int)/8;
      assert lanes[..] == before[(at as int)/8 := before[(at as int)/8] ^ ((value as bv64) << (8*((at as int)%8)))];
      assert lanes[..] == S.XorByte(before,at as int,value);
    }

    method Permute() returns(ghost trace: seq<int>)
      requires Valid()
      modifies lanes,scratch,parity
      ensures Valid() && lanes[..] == P.Iter(old(lanes[..]),24)
      ensures trace == SpongePermuteTrace()
    { ghost var permuteScratchTrace: seq<int>;
      permuteScratchTrace := K.PermuteScratch(lanes,scratch,parity,offsets,sources);
      trace := ST.Call(1,1017,5) + permuteScratchTrace; }

    method {:isolate_assertions} AbsorbOne(value: bv8) returns(ghost trace: seq<int>)
      requires Valid() && !squeezing
      modifies this,lanes,scratch,parity
      ensures Valid() && Model() == S.AbsorbOne(old(Model()),value)
      ensures position as int == AbsorbNext(old(position) as int,rate as int)
      ensures trace == AbsorbOneTrace(old(position),rate)
    {
      ghost var before := Model();
      ghost var xorTrace: seq<int>;
      xorTrace := XorByte(position,value);
      trace := ST.Call(1,1,2) + xorTrace + ST.Ops(1,0,0,0,0,0,0) + ST.Branch(2, position+1 == rate);
      if position+1 == rate {
        ghost var permuteTrace: seq<int>;
        permuteTrace := Permute(); position := 0;
        trace := trace + ST.Call(3,2,0) + permuteTrace;
      } else { position := position+1; trace := trace + ST.Ops(1,0,0,0,0,0,0); }
      S.AbsorbOneEquation(before,value);
    }

    // status 0=updated, 1=input after output, 2=invalid slice. Invalid calls
    // preserve every state byte; phase errors take precedence over bounds.
    method {:isolate_assertions} Update(input: array<bv8>, offset: T.I, length: T.I) returns(status: T.I, ghost trace: seq<int>)
      requires Valid() && T.JavaLength(input.Length)
      modifies this,lanes,scratch,parity
      ensures Valid()
      ensures status == (if old(squeezing) then 1 else
        if offset < 0 || offset as int > input.Length || length < 0 || length as int > input.Length-offset as int then 2 else 0)
      ensures status != 0 ==> Model() == old(Model())
      ensures status == 0 ==> Model() == S.Absorb(old(Model()),input[offset as int..offset as int+length as int])
      ensures status == 0 ==> position as int == AbsorbPosition(old(position) as int,rate as int,length as int)
      ensures trace == UpdateTrace(old(squeezing),old(position) as int,rate as int,input.Length,offset as int,length as int)
    {
      trace := ST.Branch(1,squeezing);
      if squeezing { status := 1; return; }
      var size: T.I := input.Length as T.I;
      trace := trace + UpdateBoundsTrace(offset as int,size as int,length as int)
        + ST.Branch(2,UpdateRejects(offset as int,size as int,length as int));
      if offset < 0 || offset > size || length < 0 || length > size-offset { status := 2; return; }
      ghost var before := Model();
      ghost var start := position;
      ghost var bytes := input[offset as int..offset as int+length as int];
      S.AbsorbEmpty(before);
      trace := trace + ST.LoopBound(3,0) + ST.LoopBound(4,length as int);
      ghost var prefix := trace;
      for i: T.I := 0 to length
        modifies this,lanes,scratch,parity
        invariant Valid() && !squeezing
        invariant Model() == S.Absorb(before,bytes[..i as int])
        invariant position as int == AbsorbPosition(start as int,rate as int,i as int)
        invariant trace == prefix + UpdateUpTo(start as int,rate as int,offset as int,i as int)
      {
        S.AbsorbStep(before,bytes[..i as int],input[offset+i]);
        trace := trace + ST.LoopCheck(5,true,i as int) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(6,5,(offset+i) as int);
        ghost var absorbTrace: seq<int>;
        absorbTrace := AbsorbOne(input[offset+i]);
        trace := trace + ST.Call(7,3,1) + absorbTrace;
        assert bytes[..i as int]+[bytes[i]] == bytes[..i as int+1];
      }
      trace := trace + ST.LoopCheck(5,false,length as int);
      assert bytes[..length as int] == bytes;
      assert Model() == S.Absorb(before,bytes);
      assert bytes == input[offset as int..offset as int+length as int];
      status := 0;
    }

    method {:isolate_assertions} Start() returns(ghost trace: seq<int>)
      requires Valid()
      modifies this,lanes,scratch,parity
      ensures Valid() && squeezing && Model() == S.Start(old(Model()))
      ensures position as int == StartedPosition(old(squeezing),old(position) as int)
      ensures trace == StartTrace(old(squeezing),old(position),rate)
    {
      ghost var before := Model();
      trace := ST.Branch(1,!squeezing);
      if !squeezing {
        ghost var first: seq<int>; ghost var second: seq<int>; ghost var permuteTrace: seq<int>;
        first := XorByte(position,0x1f);
        trace := trace + ST.Call(2,1,2) + first + ST.Ops(0,1,0,0,0,0,0);
        second := XorByte(rate-1,0x80);
        trace := trace + ST.Call(3,1,2) + second;
        permuteTrace := Permute();
        trace := trace + ST.Call(4,2,0) + permuteTrace;
        position := 0; squeezing := true;
        S.PadEquation(before);
      }
    }

    method {:isolate_assertions} Next() returns(value: bv8, ghost trace: seq<int>)
      requires Valid() && squeezing
      modifies this,lanes,scratch,parity
      ensures Valid() && squeezing
      ensures S.ReadResult(Model(),[value]) == S.Next(old(Model()))
      ensures position as int == NextPosition(old(position) as int,rate as int)
      ensures trace == NextTrace(old(position) as int,rate as int)
    {
      ghost var before := Model();
      trace := ST.Branch(1,position == rate);
      if position == rate {
        ghost var permuteTrace: seq<int>;
        permuteTrace := Permute(); position := 0;
        trace := trace + ST.Call(2,2,0) + permuteTrace;
      }
      S.ByteAtEquation(lanes[..],position as int);
      trace := trace + ST.Ops(0,0,0,1,0,0,0) + ST.Read(3,0,(position/8) as int) + ST.Ops(0,0,1,0,1,1,1);
      value := ((lanes[position/8] >> (8*(position%8))) & 255) as bv8;
      trace := trace + ST.Ops(1,0,0,0,0,0,0);
      position := position+1;
      S.NextEquation(before);
    }

    method {:isolate_assertions} Read(output: array<bv8>) returns(ghost trace: seq<int>)
      requires Valid() && T.JavaLength(output.Length)
      requires (output as object) != (sources as object)
      requires (output as object) != (offsets as object)
      modifies this,lanes,scratch,parity,output
      ensures Valid() && squeezing
      ensures S.ReadResult(Model(),output[..]) == S.Read(old(Model()),output.Length)
      ensures trace == ReadTrace(old(squeezing),old(position),rate,output.Length)
    {
      ghost var before := Model();
      ghost var startTrace: seq<int>;
      startTrace := Start();
      trace := ST.Call(1,5,0) + startTrace;
      ghost var initial := Model();
      ghost var start := position;
      S.RawReadEmpty(initial);
      var length: T.I := output.Length as T.I;
      trace := trace + ST.LoopBound(2,0) + ST.LoopBound(3,length as int);
      ghost var prefix := trace;
      for i: T.I := 0 to length
        modifies this,lanes,scratch,parity,output
        invariant Valid() && squeezing
        invariant S.ReadResult(Model(),output[..i as int]) == S.RawRead(initial,i as int)
        invariant position as int == SqueezePosition(start as int,rate as int,i as int)
        invariant trace == prefix + ReadUpTo(start as int,rate as int,i as int)
      {
        S.RawReadStep(initial,i as int);
        ghost var nextTrace: seq<int>;
        trace := trace + ST.LoopCheck(4,true,i as int) + ST.Call(5,6,0);
        output[i], nextTrace := Next();
        trace := trace + nextTrace + ST.Write(6,6,i as int);
      }
      trace := trace + ST.LoopCheck(4,false,length as int);
    }

    // Source-level erasure contract. Physical/JIT/provider erasure is a runtime
    // trust assumption; the proof does not make a machine-memory timing claim.
    method Destroy() returns(ghost trace: seq<int>)
      requires Valid()
      modifies this,lanes,scratch,parity
      ensures Valid() && !squeezing && position == 0
      ensures forall i: int :: 0 <= i < 25 ==> lanes[i] == 0 && scratch[i] == 0
      ensures forall i: int :: 0 <= i < 5 ==> parity[i] == 0
      ensures trace == DestroyTrace()
    {
      ghost var wipeLanesTrace: seq<int>; ghost var wipeScratchTrace: seq<int>; ghost var wipeParityTrace: seq<int>;
      wipeLanesTrace := K.Wipe(lanes); wipeScratchTrace := K.Wipe(scratch); wipeParityTrace := K.Wipe(parity);
      trace := ST.Call(1,1012,1) + wipeLanesTrace + ST.Call(2,1012,1) + wipeScratchTrace
        + ST.Call(3,1012,1) + wipeParityTrace;
      position := 0; squeezing := false;
    }
  }
}
