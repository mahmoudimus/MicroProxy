#!/usr/bin/env python3
"""Write single-mutation copies of formal/crypto/NativeCodec.dfy (and, for the
vocabulary controls, of formal/source/SourceTrace.dfy).

Each control is exactly one textual replacement of a string that must occur
exactly once in its file.  The expected checker diagnostic (stable CMC code plus
a message fragment) is recorded in manifest.json next to the mutants and is what
run_controls.py requires.  This script never invokes Dafny.

  python3 make_controls.py --source formal/crypto/NativeCodec.dfy --output DIR
"""
import argparse
import hashlib
import json
import pathlib
import sys

CODEC = "crypto/NativeCodec.dfy"
TRACE = "source/SourceTrace.dfy"

# name, gate, old, new, expected code, expected message fragment[, file relative to formal/]
CONTROLS = [
    # ---- dropped / swapped / wrong events in traced methods
    ("drop_ops_compress", "drop an event",
     "      + ST.Ops(0,1,1,0,0,0,0) + ST.Ops(1,1,0,0,0,0,0) + ST.Ops(0,0,0,0,0,1,1) + ST.Ops(1,0,0,0,0,0,0)\n      + ST.Call(2,8,3)",
     "      + ST.Ops(1,1,0,0,0,0,0) + ST.Ops(0,0,0,0,0,1,1) + ST.Ops(1,0,0,0,0,0,0)\n      + ST.Call(2,8,3)",
     "CMC004", "Ops count does not match"),
    ("swap_ops_compress", "swap two events",
     "ST.Ops(1,0,1,0,0,0,0) + ST.Ops(0,0,1,0,0,0,0) + ST.Ops(0,0,0,0,0,0,1)\n      + ST.Ops(0,1,1,0,0,0,0)",
     "ST.Ops(0,0,1,0,0,0,0) + ST.Ops(1,0,1,0,0,0,0) + ST.Ops(0,0,0,0,0,0,1)\n      + ST.Ops(0,1,1,0,0,0,0)",
     "CMC004", "Ops count does not match"),
    ("wrong_ops_count_decompress", "wrong Ops count",
     "ST.Call(2,10,2) + PublicDivTrace() + ST.Ops(1,0,0,0,0,0,0);",
     "ST.Call(2,10,2) + PublicDivTrace() + ST.Ops(2,0,0,0,0,0,0);",
     "CMC004", "Ops count does not match"),
    ("drop_read_compress_and_encode", "drop an event",
     "ST.LoopCheck(6,true,i as int) + ST.Read(7,0,i as int) + ST.Call(8,12,2);",
     "ST.LoopCheck(6,true,i as int) + ST.Call(8,12,2);",
     "CMC004", "event order mismatch: expected Read"),
    ("wrong_site_call", "wrong site",
     "trace := trace + ST.Call(10,21,2) + encodeTrace;",
     "trace := trace + ST.Call(11,21,2) + encodeTrace;",
     "CMC005", "Call event does not match"),
    ("wrong_target_local", "wrong target",
     "      + ST.Call(2,8,3) + ExtractTrace(d);\n    reveal CompressTrace();",
     "      + ST.Call(2,9,3) + ExtractTrace(d);\n    reveal CompressTrace();",
     "CMC005", "Call event does not match"),
    ("wrong_target_untraced_method", "wrong target",
     "trace := trace + ST.Call(13,1,1) + WipeTrace(a.Length);",
     "trace := trace + ST.Call(13,2,1) + WipeTrace(a.Length);",
     "CMC005", "Call event does not match"),
    ("wrong_arity", "wrong arity",
     "trace := ST.Call(1,25,2) + rawTrace",
     "trace := ST.Call(1,25,3) + rawTrace",
     "CMC005", "Call event does not match"),
    ("wrong_role_read", "wrong role",
     "ST.LoopCheck(7,true,i as int) + ST.Read(8,0,i as int) + ST.Call(9,14,2);",
     "ST.LoopCheck(7,true,i as int) + ST.Read(8,1,i as int) + ST.Call(9,14,2);",
     "CMC010", "Read event site/role"),
    ("wrong_role_write", "wrong role",
     "trace := trace + compressTrace + ST.Write(9,2,i as int);",
     "trace := trace + compressTrace + ST.Write(9,0,i as int);",
     "CMC010", "Write event site/role"),
    ("wrong_site_read", "wrong site",
     "ST.LoopCheck(6,true,i as int) + ST.Read(7,0,i as int) + ST.Call(8,12,2);",
     "ST.LoopCheck(6,true,i as int) + ST.Read(8,0,i as int) + ST.Call(8,12,2);",
     "CMC010", "Read event site/role"),
    ("wrong_read_address", "different address expression",
     "ST.LoopCheck(6,true,i as int) + ST.Read(7,0,i as int) + ST.Call(8,12,2);",
     "ST.LoopCheck(6,true,i as int) + ST.Read(7,0,0) + ST.Call(8,12,2);",
     "CMC007", "Read address is not typed-identical"),
    ("wrong_write_address", "different address expression",
     "trace := trace + decompressTrace + ST.Write(10,2,i as int);",
     "trace := trace + decompressTrace + ST.Write(10,2,(i+1) as int);",
     "CMC007", "Write address is not typed-identical"),
    ("remove_child_decode", "remove a child-trace append",
     "trace := trace + ST.Call(10,24,1) + canonicalTrace;",
     "trace := trace + ST.Call(10,24,1);",
     "CMC005", "expected the exact actual child trace local"),
    ("swap_child_decode", "child bound to the wrong call",
     "    var raw, rawTrace := Decode(b,d);\n    DecodeVariantLemma(T.Bytes(b),d);\n    trace := ST.Call(1,25,2) + rawTrace",
     "    ghost var other: seq<int> := [];\n    var raw, rawTrace := Decode(b,d);\n    DecodeVariantLemma(T.Bytes(b),d);\n    trace := ST.Call(1,25,2) + other",
     "CMC005", "exact actual child trace local"),
    ("drop_untraced_trace_function", "untraced call without its trace",
     "trace := trace + ST.Ops(0,0,1,0,0,0,0) + ST.Call(2,10,2) + PublicDivTrace() + ST.Ops(1,0,0,0,0,0,0);",
     "trace := trace + ST.Ops(0,0,1,0,0,0,0) + ST.Call(2,10,2) + ST.Ops(1,0,0,0,0,0,0);",
     "CMC006", "untraced-call trace function"),
    ("wrong_untraced_trace_function", "untraced call with the wrong trace function",
     "ST.Call(2,10,2) + PublicDivTrace() + ST.Ops(1,0,0,0,0,0,0);",
     "ST.Call(2,10,2) + PublicModTrace() + ST.Ops(1,0,0,0,0,0,0);",
     "CMC006", "untraced-call trace function"),
    # ---- derived traces of the untraced pure helpers
    ("wrong_ops_extract_trace", "wrong Ops count",
     "{ ST.Ops(0,0,0,0,0,0,1) + ST.Call(1,3,1) + Pow2Trace(bits) + ST.Ops(0,1,0,0,0,1,0) }",
     "{ ST.Ops(0,0,0,0,0,0,1) + ST.Call(1,3,1) + Pow2Trace(bits) + ST.Ops(0,1,0,0,0,0,0) }",
     "CMC004", "Ops count does not match"),
    ("wrong_ops_publicdiv_trace", "wrong Ops count",
     "{ ST.Ops(0,0,0,1,0,0,0) }",
     "{ ST.Ops(0,0,0,0,1,0,0) }",
     "CMC004", "Ops count does not match"),
    ("wrong_branch_outcome_trace", "wrong branch in a derived trace",
     "{ ST.Branch(1,(d == 1)) + (if (d == 1) then [] else ST.Branch(2,(d == 10)) + (if (d == 10) then [] else [])) }",
     "{ ST.Branch(1,(d == 4)) + (if (d == 1) then [] else ST.Branch(2,(d == 10)) + (if (d == 10) then [] else [])) }",
     "CMC012", "Branch event does not match"),
    ("trace_function_binding_differs", "derived trace binds a different let",
     "  { var k := (g * GroupBytes(d)); ",
     "  { var k := (g * GroupWords(d)); ",
     "CMC014", "is not typed-identical to the actual binding"),
    # ---- untraced Wipe
    ("wipe_step_wrong_role", "wrong role in WipeStep",
     "{ ST.LoopCheck(3,true,i) + ST.Write(4,0,i) }",
     "{ ST.LoopCheck(3,true,i) + ST.Write(4,1,i) }",
     "CMC006", "WipeStep must be exactly"),
    ("wipe_body_writes_one", "Wipe body differs from the derived trace",
     "    { a[i] := 0; }\n",
     "    { a[i] := 1; }\n",
     "CMC010", "Wipe loop body must be exactly"),
    # ---- loops
    ("wrong_loopbound", "wrong loop bound",
     "trace := trace + ST.Ops(0,0,1,0,0,0,0) + ST.LoopBound(2,0) + ST.LoopBound(3,(32*d) as int);",
     "trace := trace + ST.Ops(0,0,1,0,0,0,0) + ST.LoopBound(2,0) + ST.LoopBound(3,0);",
     "CMC011", "LoopBound event does not match"),
    ("wrong_loopcheck_iteration", "wrong loop check",
     "trace := trace + ST.LoopCheck(4,true,i as int) + ST.Call(5,20,3)",
     "trace := trace + ST.LoopCheck(4,true,0) + ST.Call(5,20,3)",
     "CMC011", "LoopCheck event does not match"),
    ("wrong_loop_end", "wrong loop end",
     "    for i: T.I := 0 to 256\n      modifies a\n      invariant forall j: int :: 0 <= j < i as int ==> a[j] as int == S.Compress(T.Ints(f)[j],d as int)",
     "    for i: T.I := 0 to 255\n      modifies a\n      invariant forall j: int :: 0 <= j < i as int ==> a[j] as int == S.Compress(T.Ints(f)[j],d as int)",
     "CMC011", "LoopBound event does not match"),
    ("extra_event_in_loop", "extra recorded event",
     "trace := trace + compressTrace + ST.Write(9,2,i as int);",
     "trace := trace + compressTrace + ST.Write(9,2,i as int) + ST.Ops(1,0,0,0,0,0,0);",
     "CMC011", "extra unobserved trace packet in loop body"),
    ("missing_loop_exit_check", "missing loop exit check",
     "    trace := trace + ST.LoopCheck(6,false,256);\n    assert T.Ints(a) == S.CompressedWords",
     "    assert T.Ints(a) == S.CompressedWords",
     "CMC011", "executable statement between a loop and its LoopCheck(false,end) packet"),
    # ---- allocation and branches
    ("wrong_alloc_size", "wrong allocation size",
     "trace := trace + ST.Alloc(4,256) + ST.LoopBound(5,0) + ST.LoopBound(6,256);\n    ghost var prefix := trace;\n    DecodeUpToZero(d);",
     "trace := trace + ST.Alloc(4,255) + ST.LoopBound(5,0) + ST.LoopBound(6,256);\n    ghost var prefix := trace;\n    DecodeUpToZero(d);",
     "CMC010", "Alloc event does not match"),
    ("wrong_branch_guard", "wrong branch guard",
     "ST.Branch(3,(b.Length as T.I) != 32*d);",
     "ST.Branch(3,(b.Length as T.I) == 32*d);",
     "CMC012", "Branch event does not match"),
    ("wrong_and_branch_left", "wrong short-circuit left operand",
     "trace := trace + ST.Branch(11,d == 12) + ST.Branch(12,d == 12 && !valid);",
     "trace := trace + ST.Branch(11,d == 10) + ST.Branch(12,d == 12 && !valid);",
     "CMC012", "Branch event does not match"),
    ("wrong_conditional_test", "wrong short-circuit conditional",
     "+ (if a[i] < 0 then [] else ST.Read(6,0,i as int))",
     "+ (if a[i] < 1 then [] else ST.Read(6,0,i as int))",
     "CMC012", "conditional on the exact left operand"),
    ("conditional_wrong_branch_nonempty", "short-circuited branch not empty",
     "+ (if a[i] < 0 then [] else ST.Read(6,0,i as int))",
     "+ (if a[i] < 0 then ST.Read(6,0,i as int) else ST.Read(6,0,i as int))",
     "CMC012", "short-circuited branch of the conditional must be empty"),
    # ---- returns, ghost writes, unmodelled statements
    ("return_before_initial_packet", "unmodelled early exit",
     "    var p := Pow2(d);\n    CompressionPowerBound(d as int);",
     "    { r := 0; return; }\n    var p := Pow2(d);\n    CompressionPowerBound(d as int);",
     "CMC013", "return precedes the initial trace packet"),
    ("trace_reset_in_loop", "trace reset",
     "      trace := trace + ST.LoopCheck(7,true,i as int) + ST.Call(8,23,3) + DecodedWordTrace(d,i) + ST.Write(9,0,i as int);",
     "      trace := ST.LoopCheck(7,true,i as int) + ST.Call(8,23,3) + DecodedWordTrace(d,i) + ST.Write(9,0,i as int);",
     "CMC003", "later trace update must append"),
    ("unrecorded_array_read", "unrecorded executable array read",
     "    var a := new T.I[256 as T.I];\n    trace := trace + ST.Alloc(4,256) + ST.LoopBound(5,0) + ST.LoopBound(6,256);\n    ghost var prefix := trace;\n    DecodeUpToZero(d);",
     "    var a := new T.I[256 as T.I];\n    var spy := b[0];\n    trace := trace + ST.Alloc(4,256) + ST.LoopBound(5,0) + ST.LoopBound(6,256);\n    ghost var prefix := trace;\n    DecodeUpToZero(d);",
     "CMC004", "event order mismatch: expected Read"),
    ("unrecorded_array_write", "unrecorded executable array write",
     "    trace := trace + ST.LoopCheck(7,false,256);\n    assert T.Ints(a) == S.DecodedWords(T.Bytes(b),d as int);",
     "    trace := trace + ST.LoopCheck(7,false,256);\n    a[0] := 0;\n    assert T.Ints(a) == S.DecodedWords(T.Bytes(b),d as int);",
     "CMC004", "event order mismatch: expected Write"),
    ("unrecorded_branch", "unrecorded branch",
     "    r := Decoded(a);\n    reveal DecodeTrace();\n    return;",
     "    if d == 7 { r := InvalidWidth; }\n    r := Decoded(a);\n    reveal DecodeTrace();\n    return;",
     "CMC004", "missing Branch observation"),
    ("unrecorded_arithmetic", "unrecorded executable operation",
     "    r := Decoded(a);\n    reveal DecodeTrace();\n    return;",
     "    var junk := d + 2;\n    r := Decoded(a);\n    reveal DecodeTrace();\n    return;",
     "CMC004", "missing Ops observation"),
    ("unmodelled_while_loop", "unmodelled statement",
     "    r := Decoded(a);\n    reveal DecodeTrace();\n    return;",
     "    while false { r := InvalidWidth; }\n    r := Decoded(a);\n    reveal DecodeTrace();\n    return;",
     "CMC008", "unsupported executable statement"),
    ("unregistered_second_allocation", "extra array allocation",
     "    r := Decoded(a);\n    reveal DecodeTrace();\n    return;",
     "    var spare := new T.I[256 as T.I];\n    r := Decoded(a);\n    reveal DecodeTrace();\n    return;",
     "CMC010", "allocation target/element type is not admitted"),
    # ---- inventory, signature, public-only ensures, vocabulary
    ("extra_executable_function", "inventory",
     "  // ---------- canonical check: released first-invalid index ----------",
     "  function Extra(): int { 1 }\n  // ---------- canonical check: released first-invalid index ----------",
     "CMC001", "non-ghost function inventory"),
    ("extra_executable_method", "inventory",
     "  // ---------- canonical check: released first-invalid index ----------",
     "  method Extra() { }\n  // ---------- canonical check: released first-invalid index ----------",
     "CMC001", "non-ghost method inventory"),
    ("signature_renamed_formal", "signature",
     "  function PublicDiv(value: T.I, divisor: T.I): T.I\n    requires 0 <= value && 1 <= divisor <= 8\n    ensures PublicDiv(value,divisor) as int == (value as int)/(divisor as int)\n    ensures 0 <= PublicDiv(value,divisor) <= value\n  { value/divisor }",
     "  function PublicDiv(value: T.I, den: T.I): T.I\n    requires 0 <= value && 1 <= den <= 8\n    ensures PublicDiv(value,den) as int == (value as int)/(den as int)\n    ensures 0 <= PublicDiv(value,den) <= value\n  { value/den }",
     "CMC002", "input 1 expected divisor"),
    ("ensures_mentions_secret_formal", "published trace mentions a secret",
     "    ensures trace == CompressTrace(d)",
     "    ensures trace == CompressTrace(d + (x - x))",
     "CMC015", "mentions the non-public variable x"),
    ("ensures_wrong_trace_function", "published trace is another function",
     "    ensures trace == CompressTrace(d)",
     "    ensures trace == DecompressTrace(d)",
     "CMC015", "not a call of the exact public trace function"),
    ("ensures_released_not_declared", "undeclared declassification",
     "    ensures trace == EncodeTrace(d)",
     "    ensures trace == EncodeTrace(if FirstInvalid(T.Ints(f)) == 256 then d else d)",
     "CMC015", "mentions the non-public variable f"),
    ("ensures_mentions_output_formal", "published trace mentions an output",
     "    ensures trace == CompressTrace(d)",
     "    ensures trace == CompressTrace(d + (r - r))",
     "CMC015", "mentions the non-public variable r"),
    ("released_argument_secret_decode", "released call with a secret argument",
     "    ensures trace == DecodeTrace(d,b.Length,DecodeFirstInvalid(T.Bytes(b),d as int))",
     "    ensures trace == DecodeTrace(d,b.Length,DecodeFirstInvalid(T.Bytes(b),b[0] as int))",
     "CMC015", "released call is not in its exact approved form"),
    ("released_argument_secret_iscanonical", "released call with a secret argument",
     "    ensures trace == IsCanonicalTrace(FirstInvalid(T.Ints(a)))",
     "    ensures trace == IsCanonicalTrace(FirstInvalid([a[0] as int]))",
     "CMC015", "released call is not in its exact approved form"),
    ("untraced_trace_param_secret_publicdiv", "untraced trace function takes a secret scalar",
     "opaque ghost function PublicDivTrace(): seq<int>",
     "opaque ghost function PublicDivTrace(value: T.I := 0): seq<int>",
     "CMC015", "takes the non-public parameter value"),
    ("untraced_trace_param_secret_extract", "untraced trace function takes a secret scalar",
     "opaque ghost function ExtractTrace(bits: T.I): seq<int>",
     "opaque ghost function ExtractTrace(bits: T.I, value: T.L := 0): seq<int>",
     "CMC015", "takes the non-public parameter value"),
    ("marker_body_tampered", "vocabulary marker",
     "  ghost function Branch(site: int, taken: bool): seq<int>\n  { O.Encode(O.Branch(site, taken)) }",
     "  ghost function Branch(site: int, taken: bool): seq<int>\n  { O.Encode(O.Branch(site, !taken)) }",
     "CMC009", "marker helper changes or reorders positional formal", TRACE),
    # ---- variable-time operations (CMC016) and slices
    ("shift_bv16", "shift outside bv64",
     "var correction: T.I := (((biased as bv64) >> (15 as T.I)) & 1) as T.I;",
     "var correction: T.I := (((biased as bv16) >> (15 as T.I)) & 1) as T.I;",
     "CMC016", "shift outside bv64"),
    ("shift_secret_distance", "shift by a secret distance",
     "var quotient: T.I := ((product as bv64) >> (24 as T.I)) as T.I;",
     "var quotient: T.I := ((product as bv64) >> x) as T.I;",
     "CMC016", "shift distance is neither a literal nor public"),
    ("div_secret_operand", "division of a secret value",
     "var dividend: T.I := p*x + 1664;", "var dividend: T.I := p*x/1 + 1664;",
     "CMC016", "/ or % on a non-public operand"),
    ("public_div_secret_value", "public-metadata helper called with a secret value",
     "var dividend: T.I := 3329*y + PublicDiv(p,2);", "var dividend: T.I := 3329*y + PublicDiv(y,2);",
     "CMC016", "non-public argument value of PublicDiv"),
    ("array_slice_read", "slice recorded as one read",
     "      b[i] := EncodedByte(f,d,i);\n", "      b[i] := EncodedByte(f,d,i);\n      var tail := f[i..];\n",
     "CMC008", "slice is not admitted in executable code"),
]


def build(source_text, control):
    name, gate, old, new = control[0], control[1], control[2], control[3]
    count = source_text.count(old)
    if count != 1:
        raise SystemExit("control %s: pattern occurs %d times (need exactly 1)" % (name, count))
    mutated = source_text.replace(old, new, 1)
    if mutated == source_text:
        raise SystemExit("control %s: mutation is a no-op" % name)
    return mutated


def write_mutants(formal, outdir):
    """Write outdir/<name>.dfy and outdir/manifest.json; return the manifest."""
    formal = pathlib.Path(formal)
    outdir = pathlib.Path(outdir)
    outdir.mkdir(parents=True, exist_ok=False)
    names = [c[0] for c in CONTROLS]
    if len(set(names)) != len(names):
        raise SystemExit("duplicate control names")
    manifest = {"controls": []}
    for control in CONTROLS:
        relative = control[6] if len(control) > 6 else CODEC
        text = (formal / relative).read_text()
        mutated = build(text, control)
        path = outdir / (control[0] + ".dfy")
        path.write_text(mutated)
        manifest["controls"].append({
            "name": control[0], "gate": control[1], "code": control[4], "text": control[5], "file": relative,
            "sha256": hashlib.sha256(mutated.encode()).hexdigest(),
        })
    (outdir / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
    return manifest


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--formal", required=True, help="path to the formal/ tree")
    ap.add_argument("--output", required=True, help="new directory for the mutants (must not exist)")
    args = ap.parse_args()
    manifest = write_mutants(args.formal, args.output)
    print("wrote %d mutants to %s" % (len(manifest["controls"]), args.output))


if __name__ == "__main__":
    sys.exit(main())
