#!/usr/bin/env python3
"""Write single-mutation copies of formal/crypto/NativeSampling.dfy (and, for the
provider, external-callee and vocabulary controls, of NativeJdkHash.dfy,
NativeCodec.dfy and SourceTrace.dfy).

Each control is exactly one textual replacement of a string that must occur
exactly once in its file.  The expected checker diagnostic (stable SMP code plus
a message fragment) is recorded in manifest.json next to the mutants and is what
run_controls.py requires.  This script never invokes Dafny.

  python3 make_controls.py --formal formal --output DIR
"""
import argparse
import hashlib
import json
import pathlib
import sys

SAMPLING = "crypto/NativeSampling.dfy"
HASH = "crypto/NativeJdkHash.dfy"
CODEC = "crypto/NativeCodec.dfy"
TRACE = "source/SourceTrace.dfy"
SPEC = "crypto/Sampling.dfy"
TYPES = "crypto/NativeTypes.dfy"

# name, gate, old, new, expected code, expected message fragment[, file relative to formal/]
CONTROLS = [
    # ---- dropped / swapped / wrong events
    ("drop_ops_cbd2", "drop an event",
     "trace := trace + ST.Call(7,1311,2) + N.PublicModTrace() + ST.Ops(0,0,1,0,0,0,0);",
     "trace := trace + ST.Call(7,1311,2) + N.PublicModTrace();",
     "SMP004", "expected Ops"),
    ("wrong_ops_count_feed", "wrong Ops count",
     "ST.Read(18,1,(off+2) as int) + ST.Ops(1,0,1,0,0,0,0);",
     "ST.Read(18,1,(off+2) as int) + ST.Ops(1,0,0,0,0,0,0);",
     "SMP004", "Ops count does not match"),
    ("swap_events_feed", "swap two events",
     "trace := trace + ST.Read(13,1,off as int) + ST.Ops(1,0,0,0,0,0,0) + ST.Read(14,1,(off+1) as int)",
     "trace := trace + ST.Ops(1,0,0,0,0,0,0) + ST.Read(13,1,off as int) + ST.Read(14,1,(off+1) as int)",
     "SMP004", "event order mismatch: expected Read"),
    ("wrong_site_call_feed", "wrong site",
     "trace := ST.Call(1,1,1) + prefixTrace",
     "trace := ST.Call(2,1,1) + prefixTrace",
     "SMP005", "Call event does not match"),
    ("wrong_target_extract", "wrong target",
     "ST.Read(14,1,(off+1) as int) + ST.Call(15,1308,3)", "ST.Read(14,1,(off+1) as int) + ST.Call(15,1310,3)",
     "SMP005", "Call event does not match"),
    ("wrong_target_reduceonce", "wrong target",
     "ST.Call(12,1501,1) + ft", "ST.Call(12,1502,1) + ft",
     "SMP005", "Call event does not match"),
    ("wrong_target_wipe", "wrong target",
     "ST.Call(31,1301,1) + N.WipeTrace(a.Length)", "ST.Call(31,1,1) + N.WipeTrace(a.Length)",
     "SMP005", "Call event does not match"),
    ("wrong_arity_publicdiv", "wrong arity",
     "trace := trace + ST.Call(5,1310,2)", "trace := trace + ST.Call(5,1310,1)",
     "SMP005", "Call event does not match"),
    ("wrong_role_read_cbd2", "wrong role",
     "ST.Read(6,1,N.PublicDiv(i,2) as int)", "ST.Read(6,0,N.PublicDiv(i,2) as int)",
     "SMP010", "Read event site/role"),
    ("wrong_role_write_partial", "wrong role",
     "ST.Write(30,3,i as int)", "ST.Write(30,2,i as int)",
     "SMP010", "Write event site/role"),
    ("wrong_read_address_isprefix", "different address expression",
     "ST.LoopCheck(4,true,i as int) + ST.Read(5,0,i as int)",
     "ST.LoopCheck(4,true,i as int) + ST.Read(5,0,0)",
     "SMP007", "Read address is not typed-identical"),
    ("wrong_read_address_cbd2", "different address expression",
     "ST.Read(6,1,N.PublicDiv(i,2) as int)", "ST.Read(6,1,i as int)",
     "SMP007", "Read address is not typed-identical"),
    ("wrong_write_address_feed", "different address expression",
     "trace := trace + ST.Write(20,2,used as int)",
     "trace := trace + ST.Write(20,2,(used+1) as int)",
     "SMP007", "Write address is not typed-identical"),
    ("remove_child_cbd2", "remove a child-trace append",
     "ST.Call(12,1501,1) + ft + ST.Write(13,0,i as int);",
     "ST.Call(12,1501,1) + ST.Write(13,0,i as int);",
     "SMP005", "expected the exact actual child trace local"),
    ("swap_child_feed", "child bound to another value",
     "    trace := ST.Call(1,1,1) + prefixTrace + ST.Branch(2,!valid);",
     "    ghost var other: seq<int> := [];\n    trace := ST.Call(1,1,1) + other + ST.Branch(2,!valid);",
     "SMP005", "exact actual child trace local"),
    ("drop_untraced_trace_function", "untraced call without its trace",
     "ST.Call(7,1311,2) + N.PublicModTrace() + ST.Ops(0,0,1,0,0,0,0);",
     "ST.Call(7,1311,2) + ST.Ops(0,0,1,0,0,0,0);",
     "SMP006", "untraced-call trace function"),
    ("wrong_untraced_trace_function", "untraced call with the wrong trace function",
     "ST.Call(7,1311,2) + N.PublicModTrace() + ST.Ops(0,0,1,0,0,0,0);",
     "ST.Call(7,1311,2) + N.PublicDivTrace() + ST.Ops(0,0,1,0,0,0,0);",
     "SMP006", "untraced-call trace function"),
    ("wrong_untraced_trace_argument", "untraced trace function on another argument",
     "ST.Read(14,1,(off+1) as int) + ST.Call(15,1308,3) + N.ExtractTrace(4)", "ST.Read(14,1,(off+1) as int) + ST.Call(15,1308,3) + N.ExtractTrace(1)",
     "SMP006", "untraced-call trace function"),
    ("wrong_wipe_trace_argument", "untraced method trace on another array",
     "N.WipeTrace(a.Length)", "N.WipeTrace(partial.Length)",
     "SMP006", "untraced-call trace function"),
    # ---- for loops
    ("wrong_loopbound_copy", "wrong loop bound",
     "ST.LoopBound(7,used as int)", "ST.LoopBound(7,256)",
     "SMP011", "LoopBound event does not match"),
    ("wrong_loopcheck_iteration_cbd2", "wrong loop check",
     "trace := trace + ST.LoopCheck(4,true,i as int);", "trace := trace + ST.LoopCheck(4,true,0);",
     "SMP011", "LoopCheck event does not match"),
    ("missing_loop_exit_isprefix", "missing loop exit check",
     "    trace := trace + ST.LoopCheck(4,false,size as int);\n", "",
     "SMP011", "missing LoopCheck(false,end) after loop"),
    ("extra_event_in_loop", "extra recorded event",
     "+ ST.Write(30,3,i as int);", "+ ST.Write(30,3,i as int) + ST.Ops(1,0,0,0,0,0,0);",
     "SMP011", "extra unobserved trace packet in loop body"),
    # ---- the rejection while loop
    ("while_wrong_progress", "wrong while progress value",
     "ST.LoopCheck(12,true,off as int)", "ST.LoopCheck(12,true,used as int)",
     "SMP011", "LoopCheck event does not match"),
    ("while_missing_guard_branch", "missing guard event at entry",
     "trace := trace + ST.Branch(11,used < 256) + ST.LoopCheck(12,true,off as int);",
     "trace := trace + ST.LoopCheck(12,true,off as int);",
     "SMP004", "event order mismatch: expected Branch"),
    ("while_exit_wrong_outcome", "wrong exit outcome",
     "ST.LoopCheck(12,false,off as int)", "ST.LoopCheck(12,true,off as int)",
     "SMP011", "LoopCheck event does not match"),
    ("while_missing_exit", "missing while exit observations",
     "    trace := trace + ST.Branch(11,used < 256) + ST.LoopCheck(12,false,off as int);\n", "",
     "SMP012", "Branch event does not match"),
    ("while_return_in_body", "early exit from the rejection loop",
     "      V.RunStep(before,bytes,off as int);\n",
     "      V.RunStep(before,bytes,off as int);\n      if off == 3 { return; }\n",
     "SMP013", "return inside a while loop"),
    ("while_unrecorded_read", "unrecorded read in the rejection loop",
     "      V.RunStep(before,bytes,off as int);\n",
     "      V.RunStep(before,bytes,off as int);\n      var spy := b[0];\n",
     "SMP007", "Read address is not typed-identical"),
    ("while_not_admitted", "while loop outside the reviewed one",
     "    trace := trace + ST.LoopCheck(4,false,256);\n",
     "    trace := trace + ST.LoopCheck(4,false,256);\n    var w: T.I := 0;\n    while w < 1 { w := w + 1; }\n",
     "SMP011", "no while loop is admitted here"),
    # ---- allocation and branches
    ("wrong_alloc_size_feed", "wrong allocation size",
     "trace := trace + ST.Alloc(5,256)", "trace := trace + ST.Alloc(5,255)",
     "SMP010", "Alloc event does not match"),
    ("unregistered_allocation", "extra array allocation",
     "    f := new T.I[256 as T.I];\n",
     "    f := new T.I[256 as T.I];\n    var spare := new T.I[256 as T.I];\n",
     "SMP010", "allocation target/element type is not admitted"),
    ("wrong_branch_guard_feed", "wrong branch guard",
     "ST.Branch(19,x < 3329)", "ST.Branch(19,y < 3329)",
     "SMP012", "Branch event does not match"),
    ("wrong_and_branch_left_feed", "wrong short-circuit left operand",
     "trace := trace + ST.Branch(21,used < 256)", "trace := trace + ST.Branch(21,off < 256)",
     "SMP012", "Branch event does not match"),
    ("wrong_conditional_test", "wrong short-circuit conditional",
     "(if a[i] < 0 then [] else ST.Read(7,0,i as int))",
     "(if a[i] < 1 then [] else ST.Read(7,0,i as int))",
     "SMP012", "conditional on the exact left operand"),
    ("conditional_wrong_branch_nonempty", "short-circuited branch not empty",
     "(if a[i] < 0 then [] else ST.Read(7,0,i as int))",
     "(if a[i] < 0 then ST.Read(7,0,i as int) else ST.Read(7,0,i as int))",
     "SMP012", "short-circuited branch of the conditional must be empty"),
    # ---- trace writes and unmodelled statements
    ("trace_reset_in_loop", "trace reset",
     "trace := trace + ST.LoopCheck(28,true,i as int)", "trace := ST.LoopCheck(28,true,i as int)",
     "SMP003", "later trace update must append"),
    ("hidden_ghost_branch_write", "hidden ghost trace write",
     "    trace := trace + ST.LoopCheck(4,false,256);\n",
     "    trace := trace + ST.LoopCheck(4,false,256);\n    ghost var g := true;\n    if g { trace := trace + ST.Ops(0,0,0,0,0,0,0); }\n",
     "SMP003", "hidden ghost-branch trace assignment"),
    ("unrecorded_branch", "unrecorded branch",
     "    r := NeedMore(partial,off);\n", "    if off == 3 { off := 0; }\n    r := NeedMore(partial,off);\n",
     "SMP004", "missing Branch observation"),
    ("unrecorded_arithmetic", "unrecorded executable operation",
     "    r := NeedMore(partial,off);\n", "    var junk := used + 2;\n    r := NeedMore(partial,off);\n",
     "SMP004", "missing Ops observation"),
    ("unmodelled_print", "unmodelled statement",
     "    r := NeedMore(partial,off);\n", "    print 1;\n    r := NeedMore(partial,off);\n",
     "SMP008", "unsupported executable statement"),
    # ---- inventory, public-only ensures and released forms
    ("extra_executable_method", "inventory",
     "  // ---------- Cbd2: one constant trace ----------",
     "  method Extra() { }\n  // ---------- Cbd2: one constant trace ----------",
     "SMP001", "non-ghost method inventory"),
    ("extra_executable_function", "inventory",
     "  // ---------- Cbd2: one constant trace ----------",
     "  function Extra(): int { 1 }\n  // ---------- Cbd2: one constant trace ----------",
     "SMP001", "may not define executable functions"),
    ("ensures_mentions_secret_formal", "published trace mentions a secret",
     "ensures trace == FeedTrace(current.Length,", "ensures trace == FeedTrace(current.Length+((b[0] as int)-(b[0] as int)),",
     "SMP015", "mentions the non-public variable b"),
    ("ensures_mentions_output_formal", "published trace mentions an output",
     "ensures trace == FeedTrace(current.Length,", "ensures trace == FeedTrace(current.Length+(if r.Full? then 0 else 0),",
     "SMP015", "mentions the non-public variable r"),
    ("ensures_wrong_trace_function", "published trace is another function",
     "ensures trace == Cbd2Trace()", "ensures trace == IsPrefixTrace(0,0,false)",
     "SMP015", "not a call of the exact public trace function"),
    ("released_argument_changed_isprefix", "released call on another value",
     "IsPrefixTrace(a.Length,N.FirstInvalid(T.Ints(a)),", "IsPrefixTrace(a.Length,N.FirstInvalid(T.Ints(a)[1..]),",
     "SMP015", "released call is not in its exact approved form"),
    ("released_pattern_changed_feed", "released call on another value",
     "AcceptPattern(T.Bytes(b)))", "AcceptPattern(T.Bytes(b)[3..]))",
     "SMP015", "released call is not in its exact approved form"),
    ("released_not_declared_isprefix", "undeclared declassification",
     "N.FirstInvalid(T.Ints(a)),FirstNegative(T.Ints(a)))", "N.FirstInvalid(T.Ints(a)),S.Prefix(T.Ints(a)))",
     "SMP015", "reads array contents outside an approved released form"),
    ("external_trace_param_secret", "external untraced trace function takes a secret scalar",
     "opaque ghost function PublicModTrace(): seq<int>", "opaque ghost function PublicModTrace(value: T.I := 0): seq<int>",
     "SMP015", "takes the non-public parameter value", CODEC),
    # ---- NativeJdkHash provider axioms
    ("jdkhash_trace_extra_field", "provider trace differs",
     "O.Encode(O.ProviderCall(1,1700,1,32,0,length,32))", "O.Encode(O.ProviderCall(1,1700,1,32,0,length,33))",
     "SMP016", "must be exactly Encode(ProviderCall", HASH),
    ("jdkhash_wrong_operation", "provider trace differs",
     "O.Encode(O.ProviderCall(1,1700,2,64,0,length,64))", "O.Encode(O.ProviderCall(1,1700,1,64,0,length,64))",
     "SMP016", "must be exactly Encode(ProviderCall", HASH),
    ("jdkhash_ensures_output_length", "provider trace of another length",
     "ensures trace == HashTrace(input.Length)", "ensures trace == HashTrace(output.Length)",
     "SMP016", "is not the pinned trace axiom", HASH),
    ("jdkhash_not_axiom", "provider binding is not the reviewed extern axiom",
     '{:extern "io.github.mahmoudimus.verifiedcrypto.native_kem_hash", "sha3_512"} {:axiom}', '{:axiom}',
     "SMP016", "bodiless static extern {:axiom} provider binding", HASH),
    ("jdkhash_trace_neq", "provider axiom states a fact about the input through the trace",
     "    ensures trace == HashTrace(input.Length)\n",
     "    ensures trace != (if input.Length > 0 && input[0] == 0 then HashTrace(input.Length) else [])\n",
     "SMP016", "is not the pinned trace axiom", HASH),
    ("jdkhash_trace_prefix", "provider axiom is an ordering, not the equality",
     "    ensures trace == ExpandTrace(input.Length)\n", "    ensures trace < ExpandTrace(input.Length)\n",
     "SMP016", "is not the pinned trace axiom", HASH),
    ("jdkhash_trace_conditional", "provider axiom conditional on the input",
     "    ensures trace == HashTrace(input.Length)\n",
     "    ensures trace == (if input.Length > 0 && input[0] == 0 then HashTrace(input.Length) else HashTrace(input.Length))\n",
     "SMP016", "is not the pinned trace axiom", HASH),
    ("jdkhash_extra_trace_clause", "second clause mentioning the trace",
     "    ensures trace == HashTrace(input.Length)\n",
     "    ensures trace == HashTrace(input.Length)\n    ensures trace != []\n",
     "SMP016", "expected exactly 4 pinned ensures clauses", HASH),
    ("jdkhash_extra_input_clause", "extra assumption about the input",
     "    ensures trace == ExpandTrace(input.Length)\n",
     "    ensures trace == ExpandTrace(input.Length)\n    ensures input.Length > 0 ==> input[0] != 0\n",
     "SMP016", "expected exactly 4 pinned ensures clauses", HASH),
    ("jdkhash_provider_clause_widened", "provider contract clause changed",
     "    ensures output[..] == H.H(input[..])\n",
     "    ensures output[..] == H.H(input[..]) && (input.Length > 0 ==> input[0] != 0)\n",
     "SMP016", "is not the pinned provider contract clause", HASH),
    ("jdkhash_requires", "provider binding gains a precondition",
     "    Hash(input: array<bv8>) returns(output: array<bv8>, ghost trace: seq<int>)\n",
     "    Hash(input: array<bv8>) returns(output: array<bv8>, ghost trace: seq<int>)\n    requires input.Length < 1000\n",
     "SMP016", "may not have requires, modifies or reads clauses", HASH),
    # ---- declaration contract (SMP002)
    ("trace_function_extra_param", "trace function takes a non-scalar parameter",
     "opaque ghost function Cbd2Trace(): seq<int>", "opaque ghost function Cbd2Trace(z: seq<int> := []): seq<int>",
     "SMP002", "takes a parameter outside"),
    ("method_extra_input", "root method signature differs",
     "  method IsPrefix(a: array<T.I>) returns", "  method IsPrefix(a: array<T.I>, extra: bool := false) returns",
     "SMP002", "input signature mismatch"),
    # ---- released definitions pinned (SMP015)
    ("released_body_first_negative", "released function widened",
     "  { N.FirstInvalid(f) < |f| && f[N.FirstInvalid(f)] < 0 }",
     "  { if N.FirstInvalid(f) < |f| then f[N.FirstInvalid(f)] < 0 else |f| > 0 && f[0] == 7 }",
     "SMP015", "released function NativeSampling._default.FirstNegative differs from its pinned definition"),
    ("released_body_first_negative_unpinned_call", "released function calls an unpinned function",
     "  { N.FirstInvalid(f) < |f| && f[N.FirstInvalid(f)] < 0 }",
     "  { N.FirstInvalid(f) < |f| && f[N.FirstInvalid(f)] < 0 && PrefixValid(|f|,0) }",
     "SMP015", "calls the unpinned function NativeSampling._default.PrefixValid"),
    ("released_body_accept_pattern", "released function widened",
     "if k%2 == 0 then S.First(bytes,3*(k/2)) < 3329 else", "if k%2 == 0 then S.First(bytes,3*(k/2)) < 3330 else",
     "SMP015", "released function NativeSampling._default.AcceptPattern differs from its pinned definition"),
    ("released_body_first_invalid", "released codec function changed",
     "{ FirstInvalidFrom(f,0) }", "{ FirstInvalidFrom(f,if |f| > 0 && f[0] == 7 then 0 else 0) }",
     "SMP015", "released function NativeCodec._default.FirstInvalid differs from its pinned definition", CODEC),
    ("released_body_first_invalid_from", "released codec helper changed",
     "then FirstInvalidFrom(f,i+1) else i }", "then FirstInvalidFrom(f,i+1) else i+0 }",
     "SMP015", "released function NativeCodec._default.FirstInvalidFrom differs from its pinned definition", CODEC),
    ("released_body_spec_first", "released spec function changed",
     "{ (b[off] as int)+256*((b[off+1] as int)%16) }", "{ (b[off] as int)+256*((b[off+1] as int)%32) }",
     "SMP015", "released function SamplingSpec._default.First differs from its pinned definition", SPEC),
    ("released_body_spec_second", "released spec function changed",
     "{ (b[off+1] as int)/16+16*(b[off+2] as int) }", "{ (b[off+1] as int)/16+16*(b[off+2] as int)+0 }",
     "SMP015", "released function SamplingSpec._default.Second differs from its pinned definition", SPEC),
    ("released_wrapper_ints", "released-form wrapper changed",
     "a[i] as int) }", "(a[i] as int)+0) }",
     "SMP015", "released function NativeTypes._default.Ints differs from its pinned definition", TYPES),
    ("released_wrapper_bytes", "released-form wrapper changed",
     "{ a[..] }", "{ a[0..] }",
     "SMP015", "released function NativeTypes._default.Bytes differs from its pinned definition", TYPES),
    # ---- variable-time operations (SMP017) and slices
    ("shift_bv16", "shift outside bv64",
     "      var x: T.L := b[N.PublicDiv(i,2)] as T.L;\n",
     "      var x: T.L := ((b[N.PublicDiv(i,2)] as bv16) >> 1) as T.L;\n",
     "SMP017", "shift outside bv64"),
    ("shift_distance_not_literal", "shift by a non-literal distance",
     "      var x: T.L := b[N.PublicDiv(i,2)] as T.L;\n",
     "      var x: T.L := ((b[N.PublicDiv(i,2)] as bv64) >> (b[0] as T.I)) as T.L;\n",
     "SMP017", "shift distance is not a literal"),
    ("div_secret_operand", "division of a secret value",
     "      var x: T.L := b[N.PublicDiv(i,2)] as T.L;\n",
     "      var x: T.L := (b[N.PublicDiv(i,2)] as T.L)/1;\n",
     "SMP017", "/ or % on a non-public operand"),
    ("extract_secret_shift", "metadata helper called with a secret distance",
     "      var low := N.Extract(x,j,1) + N.Extract(x,j+1,1);\n",
     "      var low := N.Extract(x,b[0] as T.I,1) + N.Extract(x,j+1,1);\n",
     "SMP017", "non-public argument shift of Extract"),
    ("public_mod_secret_value", "public-metadata helper called with a secret value",
     "      var j: T.I := 4*N.PublicMod(i,2);\n",
     "      var j: T.I := 4*N.PublicMod(b[0] as T.I,2);\n",
     "SMP017", "non-public argument value of PublicMod"),
    ("array_slice_read", "slice recorded as one read",
     "      assert (3329+low-high)%3329 == (low-high)%3329;\n",
     "      assert (3329+low-high)%3329 == (low-high)%3329;\n      var tail := b[2..];\n      trace := trace + ST.Read(14,1,2);\n",
     "SMP008", "slice is not admitted in executable code"),
    # ---- vocabulary
    ("marker_body_tampered", "vocabulary marker",
     "  ghost function Branch(site: int, taken: bool): seq<int>\n  { O.Encode(O.Branch(site, taken)) }",
     "  ghost function Branch(site: int, taken: bool): seq<int>\n  { O.Encode(O.Branch(site, !taken)) }",
     "SMP009", "marker helper changes or reorders positional formal", TRACE),
]


def build(source_text, control):
    name, old, new = control[0], control[2], control[3]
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
        relative = control[6] if len(control) > 6 else SAMPLING
        mutated = build((formal / relative).read_text(), control)
        (outdir / (control[0] + ".dfy")).write_text(mutated)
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
