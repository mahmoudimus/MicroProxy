#!/usr/bin/env python3
"""Write single-mutation copies of formal/crypto/NativeShake.dfy.

Each control is exactly one textual replacement of a string that must occur
exactly once in the source.  The expected checker diagnostic (stable SMC code
plus a message fragment) is recorded in manifest.json next to the mutants and
is what run_controls.py requires.  This script never invokes Dafny.

  python3 make_controls.py --source formal/crypto/NativeShake.dfy --output DIR
"""
import argparse
import hashlib
import json
import pathlib
import sys

# name, gate, old, new, expected code, expected message fragment
CONTROLS = [
    ("drop_read_xorbyte", "drop an event",
     "trace := ST.Ops(0,0,0,1,0,0,0) + ST.Read(1,0,j as int);",
     "trace := ST.Ops(0,0,0,1,0,0,0);",
     "SMC004", "event order mismatch: expected Read"),
    ("drop_ops_next", "drop an event",
     "trace := trace + ST.Ops(0,0,0,1,0,0,0) + ST.Read(3,0,(position/8) as int)",
     "trace := trace + ST.Read(3,0,(position/8) as int)",
     "SMC004", "event order mismatch: expected Ops"),
    ("swap_ops_read_update", "swap two events",
     "ST.Ops(1,0,0,0,0,0,0) + ST.Read(6,5,(offset+i) as int);",
     "ST.Read(6,5,(offset+i) as int) + ST.Ops(1,0,0,0,0,0,0);",
     "SMC004", "event order mismatch: expected Ops"),
    ("wrong_site_read", "wrong site",
     "ST.Read(3,0,(position/8) as int)",
     "ST.Read(4,0,(position/8) as int)",
     "SMC010", "Read event site/role"),
    ("wrong_site_call", "wrong site",
     "trace := trace + ST.Call(7,3,1) + absorbTrace;",
     "trace := trace + ST.Call(8,3,1) + absorbTrace;",
     "SMC005", "Call event does not match"),
    ("wrong_target_local", "wrong target",
     "trace := trace + ST.Call(4,2,0) + permuteTrace;",
     "trace := trace + ST.Call(4,3,0) + permuteTrace;",
     "SMC005", "Call event does not match"),
    ("wrong_target_keccak_namespace", "wrong target",
     "ST.Call(1,1012,1) + wipeLanesTrace",
     "ST.Call(1,12,1) + wipeLanesTrace",
     "SMC005", "Call event does not match"),
    ("wrong_target_keccak_id", "wrong target",
     "ST.Call(3,1010,3) + setLaneTrace;",
     "ST.Call(3,1011,3) + setLaneTrace;",
     "SMC005", "Call event does not match"),
    ("wrong_arity", "wrong target",
     "trace := ST.Call(1,5,0) + startTrace;",
     "trace := ST.Call(1,5,1) + startTrace;",
     "SMC005", "Call event does not match"),
    ("wrong_role_read", "wrong role",
     "ST.Read(6,5,(offset+i) as int)",
     "ST.Read(6,6,(offset+i) as int)",
     "SMC010", "Read event site/role"),
    ("wrong_role_clearstep_write", "wrong role",
     "{ ST.LoopCheck(8,true,i) + ST.Write(9,0,i) }",
     "{ ST.LoopCheck(8,true,i) + ST.Write(9,5,i) }",
     "SMC010", "Write event site/role"),
    ("wrong_ops_count_next", "wrong Ops count",
     "ST.Read(3,0,(position/8) as int) + ST.Ops(0,0,1,0,1,1,1);",
     "ST.Read(3,0,(position/8) as int) + ST.Ops(0,0,1,0,1,0,1);",
     "SMC004", "Ops count does not match"),
    ("wrong_ops_count_xorwordtrace", "wrong Ops count",
     "ghost function XorWordTrace(): seq<int>\n  { ST.Ops(0,0,1,0,1,1,1) }",
     "ghost function XorWordTrace(): seq<int>\n  { ST.Ops(0,0,1,0,1,1,0) }",
     "SMC004", "Ops count does not match"),
    ("wrong_read_address", "different address expression",
     "ST.Read(6,5,(offset+i) as int)",
     "ST.Read(6,5,i as int)",
     "SMC007", "Read address is not typed-identical"),
    ("wrong_read_address_lane", "different address expression",
     "ST.Read(3,0,(position/8) as int)",
     "ST.Read(3,0,(position/8) as int + 1)",
     "SMC007", "Read address is not typed-identical"),
    ("remove_child_absorbone", "remove a child-trace append",
     "trace := trace + ST.Call(3,2,0) + permuteTrace;",
     "trace := trace + ST.Call(3,2,0);",
     "SMC005", "missing Child observation"),
    ("swap_child_destroy", "child bound to the wrong call",
     "+ ST.Call(3,1012,1) + wipeParityTrace;",
     "+ ST.Call(3,1012,1) + wipeScratchTrace;",
     "SMC005", "exact actual child trace local"),
    ("constructor_child_not_field", "child bound to the wrong source",
     "trace := ST.Call(1,10,1) + sponge.constructTrace;",
     "trace := ST.Call(1,10,1) + ConstructTrace();",
     "SMC005", "constructed object's own constructTrace"),
    ("drop_xorword_trace", "untraced pure call without its trace",
     "trace := trace + ST.Call(2,11,3) + XorWordTrace();",
     "trace := trace + ST.Call(2,11,3);",
     "SMC006", "untraced-call trace function"),
    ("unrecorded_array_read", "unrecorded executable array read",
     "S.ByteAtEquation(lanes[..],position as int);",
     "S.ByteAtEquation(lanes[..],position as int);\n      var spy := lanes[1];",
     "SMC004", "event order mismatch: expected Read"),
    ("unrecorded_array_write", "unrecorded executable array write",
     "      position := 0; squeezing := false;\n    }\n  }\n}",
     "      lanes[0] := 0; position := 0; squeezing := false;\n    }\n  }\n}",
     "SMC004", "missing Write observation"),
    ("unrecorded_branch", "unrecorded branch",
     "      position := 0; squeezing := false;\n    }\n  }\n}",
     "      if position == 0 { position := 0; }\n      position := 0; squeezing := false;\n    }\n  }\n}",
     "SMC004", "missing Branch observation"),
    ("unrecorded_arithmetic", "unrecorded executable operation",
     "      position := 0; squeezing := false;\n    }\n  }\n}",
     "      var junk := position + 2;\n      position := 0; squeezing := false;\n    }\n  }\n}",
     "SMC004", "missing Ops observation"),
    ("wrong_alloc_size", "wrong allocation size",
     "trace := trace + ST.Alloc(3,length as int);",
     "trace := trace + ST.Alloc(3,length as int + 1);",
     "SMC010", "Alloc event does not match"),
    ("wrong_alloc_size_constructor", "wrong allocation size",
     "+ ST.Alloc(3,25) + ST.Alloc(4,25) + ST.Alloc(5,5);",
     "+ ST.Alloc(3,25) + ST.Alloc(4,26) + ST.Alloc(5,5);",
     "SMC010", "Alloc event does not match"),
    ("wrong_loopbound", "wrong loop bound",
     "trace := trace + ST.LoopBound(2,0) + ST.LoopBound(3,length as int);",
     "trace := trace + ST.LoopBound(2,0) + ST.LoopBound(3,0);",
     "SMC011", "LoopBound event does not match"),
    ("wrong_loopcheck_iteration", "wrong loop check",
     "ST.LoopCheck(4,true,i as int)",
     "ST.LoopCheck(4,true,0)",
     "SMC011", "LoopCheck event does not match"),
    ("wrong_branch_guard", "wrong branch guard",
     "trace := ST.Branch(1,position == rate);",
     "trace := ST.Branch(1,position != rate);",
     "SMC012", "Branch event does not match"),
    ("extra_event_in_loop", "extra recorded event",
     "trace := trace + ST.Call(7,3,1) + absorbTrace;",
     "trace := trace + ST.Call(7,3,1) + absorbTrace + ST.Ops(1,0,0,0,0,0,0);",
     "SMC011", "extra unobserved trace packet in loop body"),
    ("return_at_top_level", "unmodeled early exit",
     "      status := 0;\n    }",
     "      status := 0; return;\n    }",
     "SMC013", "early return inside an if-block"),
    ("operand_rewritten_after_packet", "operand changed between marker and operation",
     "ST.Read(3,0,(position/8) as int) + ST.Ops(0,0,1,0,1,1,1);\n      value := ",
     "ST.Read(3,0,(position/8) as int) + ST.Ops(0,0,1,0,1,1,1);\n      position := position;\n      value := ",
     "SMC013", "rewrites an operand of a marker"),
    ("bounds_helper_prefix", "short-circuit helper differs from guard",
     "{ if offset < 0 || offset > size || length < 0 then [] else ST.Ops(0,1,0,0,0,0,0) }",
     "{ if offset < 0 || offset > size then [] else ST.Ops(0,1,0,0,0,0,0) }",
     "SMC014", "UpdateBoundsTrace condition"),
    ("missing_constructtrace", "constructor does not publish its trace",
     "      constructTrace := t;\n",
     "",
     "SMC003", "constructTrace must be written exactly"),
    ("extra_executable_method", "inventory",
     "    // Source-level erasure contract.",
     "    method Extra() { }\n    // Source-level erasure contract.",
     "SMC001", "non-ghost method inventory of Sponge"),
]


def build(source_text, control):
    name, gate, old, new, code, text = control
    count = source_text.count(old)
    if count != 1:
        raise SystemExit("control %s: pattern occurs %d times (need exactly 1)" % (name, count))
    mutated = source_text.replace(old, new, 1)
    if mutated == source_text:
        raise SystemExit("control %s: mutation is a no-op" % name)
    return mutated


def write_mutants(source, outdir):
    """Write outdir/<name>.dfy and outdir/manifest.json; return the manifest."""
    source = pathlib.Path(source)
    outdir = pathlib.Path(outdir)
    outdir.mkdir(parents=True, exist_ok=False)
    text = source.read_text()
    names = [c[0] for c in CONTROLS]
    if len(set(names)) != len(names):
        raise SystemExit("duplicate control names")
    manifest = {"source": str(source), "source_sha256": hashlib.sha256(text.encode()).hexdigest(), "controls": []}
    for control in CONTROLS:
        mutated = build(text, control)
        path = outdir / (control[0] + ".dfy")
        path.write_text(mutated)
        manifest["controls"].append({
            "name": control[0], "gate": control[1], "code": control[4], "text": control[5],
            "sha256": hashlib.sha256(mutated.encode()).hexdigest(),
        })
    (outdir / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
    return manifest


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", required=True, help="path to formal/crypto/NativeShake.dfy")
    ap.add_argument("--output", required=True, help="new directory for the mutants (must not exist)")
    args = ap.parse_args()
    manifest = write_mutants(args.source, args.output)
    print("wrote %d mutants to %s" % (len(manifest["controls"]), args.output))


if __name__ == "__main__":
    sys.exit(main())
