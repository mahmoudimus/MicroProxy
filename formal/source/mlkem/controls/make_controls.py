#!/usr/bin/env python3
"""Write single-mutation copies of formal/crypto/NativeMlKem.dfy (and, for the
vocabulary control, of formal/source/SourceTrace.dfy) for MlKemMethodCoverage.

Each control is exactly one textual replacement of a string that must occur
exactly once in its file.  The expected checker diagnostic (stable CMC code plus
a message fragment) is recorded in manifest.json next to the mutants and is what
run_controls.py requires.  This script never invokes Dafny.

  python3 make_controls.py --formal formal --output DIR
"""
import argparse
import hashlib
import json
import pathlib
import sys

KEM = "crypto/NativeMlKem.dfy"
TRACE = "source/SourceTrace.dfy"

# name, gate, old, new, expected code, expected message fragment[, file relative to formal/]
CONTROLS = [
    # ---- dropped / swapped / wrong events
    ("drop_ops_join_length", "drop an event",
     "trace := ST.Ops(1,0,0,0,0,0,0) + ST.Alloc(1,(n+m) as int);",
     "trace := ST.Alloc(1,(n+m) as int);",
     "CMC004", "event order mismatch: expected Ops"),
    ("wrong_ops_select_mask", "wrong Ops count",
     "trace := trace + ST.Ops(0,1,0,0,0,0,1);",
     "trace := trace + ST.Ops(0,1,0,0,0,0,0);",
     "CMC004", "Ops count does not match"),
    ("drop_read_select_candidate", "drop an event",
     "+ ST.Read(10,2,i as int) + ST.Ops(0,0,0,0,0,1,0) + ST.Read(11,3,i as int)",
     "+ ST.Ops(0,0,0,0,0,1,0) + ST.Read(11,3,i as int)",
     "CMC004", "event order mismatch: expected Read"),
    ("swap_index_ops_copyinto", "swap two events",
     "ST.Ops(1,0,0,0,0,0,0) + ST.Read(4,0,i as int) + ST.Write(5,1,(start+i) as int)",
     "ST.Read(4,0,i as int) + ST.Ops(1,0,0,0,0,0,0) + ST.Write(5,1,(start+i) as int)",
     "CMC004", "event order mismatch: expected Ops"),
    ("drop_arg_ops_decodekeypart", "drop an argument event",
     "trace := ST.Ops(0,0,1,0,0,0,0) + ST.Call(1,4,3) + partTrace;\n    ghost var decodeTrace",
     "trace := ST.Call(1,4,3) + partTrace;\n    ghost var decodeTrace",
     "CMC004", "event order mismatch: expected Ops"),
    ("wrong_role_select_fallback", "wrong role",
     "ST.Read(11,3,i as int)",
     "ST.Read(11,2,i as int)",
     "CMC010", "Read event site/role"),
    ("wrong_role_write_noisevector", "wrong role",
     "trace := trace + ST.Write(10,0,i as int);",
     "trace := trace + ST.Write(10,1,i as int);",
     "CMC010", "Write event site/role"),
    ("wrong_write_address_join", "different address expression",
     "ST.Write(11,2,(n+i) as int)",
     "ST.Write(11,2,i as int)",
     "CMC007", "Write address is not typed-identical"),
    ("wrong_read_address_slice", "different address expression",
     "ST.Read(5,0,((start as T.L)+(i as T.L)) as int)",
     "ST.Read(5,0,i as int)",
     "CMC007", "Read address is not typed-identical"),
    # ---- calls, child traces, callee namespaces
    ("wrong_site_call_keygen", "wrong site",
     "trace := trace + ST.Call(14,25,4) + buildTrace;",
     "trace := trace + ST.Call(15,25,4) + buildTrace;",
     "CMC005", "Call event does not match"),
    ("wrong_target_polynomial", "wrong external target",
     "trace := trace + ST.Call(4,1623,2) + subTrace;",
     "trace := trace + ST.Call(4,1622,2) + subTrace;",
     "CMC005", "Call event does not match"),
    ("wrong_arity_shake", "wrong external arity",
     "trace := trace + ST.Call(7,1112,3) + fallbackTrace;",
     "trace := trace + ST.Call(7,1112,2) + fallbackTrace;",
     "CMC005", "Call event does not match"),
    ("ghost_argument_counted", "ghost argument counted in the arity",
     "trace := trace + ST.Call(15,38,1) + sigmaWipe;",
     "trace := trace + ST.Call(15,38,2) + sigmaWipe;",
     "CMC005", "Call event does not match"),
    ("receiver_counted", "receiver counted in the arity",
     "trace := trace + ST.Call(10,45,0) + destroyTrace;",
     "trace := trace + ST.Call(10,45,1) + destroyTrace;",
     "CMC005", "Call event does not match"),
    ("remove_child_select", "remove a child-trace append",
     "trace := trace + ST.Call(11,7,4) + selectTrace;",
     "trace := trace + ST.Call(11,7,4);",
     "CMC005", "expected the exact actual child trace local"),
    ("swap_child_sample", "child bound to the wrong call",
     "trace := trace + ST.Call(6,1,1) + inputWipe;\n    var bytesWipe",
     "trace := trace + ST.Call(6,1,1) + firstWipe;\n    var bytesWipe",
     "CMC005", "expected the exact actual child trace local"),
    ("drop_sampling_child", "Sampling callee without its child trace",
     "trace := trace + ST.Call(3,1202,1) + cbdTrace;",
     "trace := trace + ST.Call(3,1202,1);",
     "CMC005", "expected the exact actual child trace local"),
    ("wrong_sampling_target", "wrong Sampling call target",
     "trace := trace + ST.Call(2,1203,2) + feedTrace;",
     "trace := trace + ST.Call(2,1202,2) + feedTrace;",
     "CMC005", "Call event does not match"),
    ("drop_jdkhash_child", "JdkHash callee without its child trace",
     "trace := trace + ST.Call(10,1701,1) + hashTrace;",
     "trace := trace + ST.Call(10,1701,1);",
     "CMC005", "expected the exact actual child trace local"),
    # ---- constructors
    ("drop_ctor_init_trace", "constructor call without its init trace",
     "trace := ST.Call(1,44,5) + PublicKeyInitTrace();",
     "trace := ST.Call(1,44,5);",
     "CMC006", "expected exactly PublicKeyInitTrace()"),
    ("wrong_ctor_init_trace", "constructor call with the wrong init trace",
     "trace := trace + ST.Call(11,44,5) + PublicKeyInitTrace();",
     "trace := trace + ST.Call(11,44,5) + SecretKeyInitTrace();",
     "CMC006", "expected exactly PublicKeyInitTrace()"),
    ("wrong_ctor_target", "wrong constructor target",
     "trace := trace + ST.Call(11,44,5) + PublicKeyInitTrace();",
     "trace := trace + ST.Call(11,46,5) + PublicKeyInitTrace();",
     "CMC005", "Call event does not match"),
    ("ctor_body_computes", "constructor does observable work",
     "hash := digest; destroyed := false;",
     "hash := digest; destroyed := a.Length == 0;",
     "CMC006", "field destroyed must be initialized"),
    # ---- loops
    ("wrong_loopbound_dot", "wrong loop bound",
     "trace := trace + ST.LoopBound(6,0) + ST.LoopBound(7,3);",
     "trace := trace + ST.LoopBound(6,0) + ST.LoopBound(7,2);",
     "CMC011", "LoopBound event does not match"),
    ("wrong_loopcheck_iteration", "wrong loop check",
     "ST.LoopCheck(3,true,i as int) + ST.Read(4,0,i as int) + ST.Write(5,1,i as int);",
     "ST.LoopCheck(3,true,0) + ST.Read(4,0,i as int) + ST.Write(5,1,i as int);",
     "CMC011", "LoopCheck event does not match"),
    ("missing_loop_exit_check", "missing loop exit check",
     "    trace := trace + ST.LoopCheck(5,false,3);\n    reveal DecodeCipherUTrace();",
     "    reveal DecodeCipherUTrace();",
     "CMC011", "missing loop false exit"),
    ("trace_reset_in_loop", "trace reset",
     "trace := trace + ST.LoopCheck(4,true,i as int) + ST.Write(5,2,i as int);\n",
     "trace := trace + ST.LoopCheck(4,true,i as int) + ST.Write(5,2,i as int);\n      trace := [];\n",
     "CMC003", "later trace update must append"),
    # ---- while loop and short-circuit guard
    ("drop_while_guard_branch", "drop the while guard branch",
     "trace := trace + ST.Branch(3,i < 3) + ST.Branch(4,i < 3 && !failed) + ST.Call(5,27,2);",
     "trace := trace + ST.Branch(3,i < 3) + ST.Call(5,27,2);",
     "CMC004", "event order mismatch: expected Branch"),
    ("wrong_while_left_operand", "wrong short-circuit left operand",
     "trace := trace + ST.Branch(3,i < 3) + ST.Branch(4,i < 3 && !failed) + ST.Call(5,27,2);",
     "trace := trace + ST.Branch(3,i <= 3) + ST.Branch(4,i < 3 && !failed) + ST.Call(5,27,2);",
     "CMC012", "Branch event does not match"),
    ("missing_while_exit", "missing while exit evaluation",
     "    trace := trace + ST.Branch(3,i < 3) + ST.Branch(4,i < 3 && !failed);\n",
     "",
     "CMC012", "Branch event does not match"),
    ("drop_while_increment_ops", "unrecorded executable operation",
     "+ ST.Write(7,1,i as int) + ST.Ops(1,0,0,0,0,0,0);",
     "+ ST.Write(7,1,i as int);",
     "CMC004", "missing Ops observation"),
    # ---- if statements and if-expressions
    ("wrong_branch_guard", "wrong branch guard",
     "ST.Branch(7,sample.Failure?)",
     "ST.Branch(7,sample.Success?)",
     "CMC012", "Branch event does not match"),
    ("unrecorded_branch", "unrecorded branch",
     "trace := trace + ST.Call(2,19,2) + dotTrace + ST.Branch(3,inverse);",
     "trace := trace + ST.Call(2,19,2) + dotTrace;",
     "CMC004", "event order mismatch: expected Branch"),
    ("wrong_ite_arm_ops", "wrong if-expression arm",
     "        + (if transposed then ST.Ops(1,0,1,0,0,0,0) else ST.Ops(1,0,1,0,0,0,0))\n        + ST.Read(7,0,(if",
     "        + (if transposed then ST.Ops(1,0,1,0,0,0,0) else ST.Ops(1,0,0,0,0,0,0))\n        + ST.Read(7,0,(if",
     "CMC004", "Ops count does not match"),
    ("wrong_ite_read_address", "different address expression",
     "ST.Read(7,0,(if transposed then 3*j+i else 3*i+j) as int)",
     "ST.Read(7,0,(3*i+j) as int)",
     "CMC007", "Read address is not typed-identical"),
    ("select_mask_branches_on_match", "secret-dependent selection branch",
     "var mask := (((diff as bv64)-1) >> 56) as bv8;",
     "var mask: bv8 := if diff == 0 then 255 else 0;",
     "CMC004", "event order mismatch: expected Branch"),
    # ---- allocation and unrecorded work
    ("wrong_alloc_size", "wrong allocation size",
     "trace := trace + ST.Alloc(6,32);",
     "trace := trace + ST.Alloc(6,33);",
     "CMC010", "Alloc event does not match"),
    ("unrecorded_array_read", "unrecorded executable array read",
     "    var first := a[0];\n    trace := ST.Read(1,0,0);\n    r := new array<T.I>[3 as T.I](j => first);\n    trace := trace + ST.Alloc(2,3);",
     "    var first := a[0];\n    r := new array<T.I>[3 as T.I](j => first);\n    trace := ST.Alloc(2,3);",
     "CMC004", "event order mismatch: expected Read"),
    ("unrecorded_array_write", "unrecorded executable array write",
     "    trace := trace + ST.Write(7,1,n as int);\n",
     "",
     "CMC004", "missing Write observation"),
    # ---- inventory and published-trace (declassification) contract
    ("extra_executable_method", "inventory",
     "  method WipeBytes(a: array<bv8>) returns(ghost trace: seq<int>)",
     "  method Spare() { }\n  method WipeBytes(a: array<bv8>) returns(ghost trace: seq<int>)",
     "CMC001", "non-ghost method inventory"),
    ("ensures_wrong_trace_function", "published trace is another function",
     "ensures trace == JoinTrace(a.Length,b.Length)",
     "ensures trace == TagTrace(a.Length)",
     "CMC015", "not a call of the exact public trace function"),
    ("ensures_mentions_secret_formal", "published trace mentions a secret",
     "ensures trace == TagTrace(a.Length)",
     "ensures trace == TagTrace(tag as int)",
     "CMC015", "non-public variable tag"),
    ("ensures_mentions_output_formal", "published trace mentions an output",
     "ensures trace == SliceTrace(start as int,length as int)",
     "ensures trace == SliceTrace(start as int,b.Length)",
     "CMC015", "length of the non-input variable b"),
    ("released_not_declared", "undeclared declassification",
     "ensures trace == SampleTrace(SampleRelease(rho[..],i as int,j as int),",
     "ensures trace == SampleTrace(SampleKept(rho[..]),",
     "CMC015", "not an exact approved release form"),
    ("released_argument_secret_sample", "released call with a secret argument",
     "ensures trace == SampleTrace(SampleRelease(rho[..],i as int,j as int),",
     "ensures trace == SampleTrace(SampleRelease(rho[..],i as int,(rho[0] as int) % 3),",
     "CMC015", "not an exact approved release form"),
    ("released_argument_message_encaps", "released call on the secret message",
     "ensures trace == EncapsTrace(bytes.Length,m.Length,KeyRelease(bytes[..]),",
     "ensures trace == EncapsTrace(bytes.Length,m.Length,KeyRelease(m[..]),",
     "CMC015", "not an exact approved release form"),
    ("pattern_release_not_declared", "acceptance patterns of the secret seed released",
     "KeyGenRelease(seed[..]),KeyGenPatterns(seed[..]))\n  {\n    trace := ST.Branch(1,seed.Length != 64);",
     "KeyGenRelease(seed[..]),ParseMatrixPatterns(seed[..]))\n  {\n    trace := ST.Branch(1,seed.Length != 64);",
     "CMC015", "not an exact approved release form"),
    # ---- payload-sensitive runtime operations and pinned release bodies
    ("bv16_mask_shift", "selection mask through a bv16 shift (sign-branching runtime helper)",
     "var mask := (((diff as bv64)-1) >> 56) as bv8;",
     "var mask := (((diff as bv16)-1) >> 8) as bv8;",
     "CMC016", "payload-sensitive runtime shift"),
    ("secret_division_select", "division of the secret comparison accumulator",
     "    trace := trace + ST.Ops(0,1,0,0,0,0,1);\n",
     "    trace := trace + ST.Ops(0,1,0,0,0,0,1);\n    var q: T.I := ((diff as T.I)-1) / 2;\n    trace := trace + ST.Ops(0,1,0,1,0,0,0);\n",
     "CMC016", "payload-sensitive runtime division"),
    ("release_body_changed", "KeyGenRelease releases the secret sigma's schedule",
     "{ if |seed| == 64 then MatrixRelease(J.G(seed[..32]+[3 as bv8])[..32]) else Shape(9) }",
     "{ if |seed| == 64 then MatrixRelease(J.G(seed[..32]+[3 as bv8])[32..]) else Shape(9) }",
     "CMC017", "release function body differs from its pinned form: KeyGenRelease"),
    ("marker_body_tampered", "vocabulary marker",
     "  ghost function Branch(site: int, taken: bool): seq<int>\n  { O.Encode(O.Branch(site, taken)) }",
     "  ghost function Branch(site: int, taken: bool): seq<int>\n  { O.Encode(O.Branch(site, !taken)) }",
     "CMC009", "marker helper changes or reorders positional formal", TRACE),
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
        relative = control[6] if len(control) > 6 else KEM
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
