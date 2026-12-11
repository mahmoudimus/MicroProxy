#!/usr/bin/env python3
"""Negative controls for SamplingMethodCoverage.

Builds nothing.  Given an already built plugin DLL, a Dafny launcher and a copy
of the repo `formal/` tree, it writes the single-mutation controls from
make_controls.py and, for every one:

  1. resolves the mutant WITHOUT the plugin; it must resolve cleanly, so a
     plugin failure cannot be a parse/type error;
  2. resolves it WITH the plugin; it must fail with the control's expected SMP
     code and message fragment, and must not print the SAMPLING-METHOD-COVERAGE OK
     line or report an internal checker fault (SMP999).

The unmodified source must pass with the plugin first.  Exit status is 0 only
if every control failed for its intended reason.

  python3 run_controls.py --dafny /path/dafny --plugin /path/SamplingMethodCoverage.dll \\
      --source-root /path/to/copy/of/formal --output /path/to/new/empty/dir
"""
import argparse
import importlib.util
import os
import pathlib
import re
import subprocess
import sys

OK_LINE = "SAMPLING-METHOD-COVERAGE OK:"


def load_make_controls():
    here = pathlib.Path(__file__).resolve().parent
    spec = importlib.util.spec_from_file_location("make_controls", here / "make_controls.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(cmd, timeout):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, "timeout after %ss" % timeout
    return p.returncode, p.stdout + p.stderr


def overlay(source_root, work, mutant_file, relative):
    """Relative includes resolve against the including file's own path, so the
    overlay mirrors the formal/ tree: the directories on the mutated file's path
    are real directories, the files of crypto/ are copied (their includes of a
    mutated SourceTrace must stay inside the overlay), everything else is linked,
    and the mutated file replaces its original."""
    parts = pathlib.PurePosixPath(relative).parts

    def build(src, dst, rest, copy):
        dst.mkdir(parents=True, exist_ok=True)
        for entry in sorted(src.iterdir()):
            target = dst / entry.name
            if rest and entry.name == rest[0]:
                if len(rest) == 1:
                    target.write_text(mutant_file.read_text())
                else:
                    build(entry, target, rest[1:], copy or entry.name == "crypto")
            elif entry.name == "crypto" and src == source_root:
                build(entry, target, [], True)
            elif copy and entry.is_file():
                target.write_text(entry.read_text())
            else:
                os.symlink(entry.resolve(), target)

    build(source_root, work, list(parts), False)
    return work / relative


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dafny", required=True)
    ap.add_argument("--plugin", required=True)
    ap.add_argument("--source-root", required=True, help="copy of the repo formal/ tree")
    ap.add_argument("--output", required=True, help="new directory; must not exist")
    ap.add_argument("--timeout", type=int, default=600)
    args = ap.parse_args()

    dafny = str(pathlib.Path(args.dafny).resolve())
    plugin = str(pathlib.Path(args.plugin).resolve())
    source_root = pathlib.Path(args.source_root).resolve()
    out = pathlib.Path(args.output)
    real = source_root / "crypto" / "NativeSampling.dfy"
    for label, path in (("dafny", dafny), ("plugin", plugin), ("NativeSampling.dfy", str(real))):
        if not os.path.exists(path):
            sys.exit("missing %s: %s" % (label, path))
    if not (source_root / "source" / "SourceTrace.dfy").exists():
        sys.exit("--source-root does not look like a formal/ tree (source/SourceTrace.dfy missing)")
    if out.exists():
        sys.exit("--output already exists; refusing to reuse a previous run: %s" % out)
    out.mkdir(parents=True)
    out = out.resolve()

    mc = load_make_controls()
    manifest = mc.write_mutants(source_root, out / "mutants")

    failures = []

    # NativeSampling.dfy and NativeJdkHash.dfy are resolved together (the
    # checker requires both modules).
    def resolve(path, with_plugin):
        cmd = [dafny, "resolve", str(path), str(path.parent / "NativeJdkHash.dfy")]
        if with_plugin:
            cmd += ["--plugin", plugin]
        return run(cmd, args.timeout)

    # Sanity: the unmodified source passes with the plugin.
    rc, text = resolve(real, True)
    base_ok = rc == 0 and OK_LINE in text and "qualification=false" in text
    print("baseline %s: %s" % ("real NativeSampling.dfy", "PASS" if base_ok else "FAIL"))
    if not base_ok:
        print(text)
        print("SAMPLING-CONTROLS passed=0 failed=%d total=%d (baseline failed)" % (len(manifest["controls"]), len(manifest["controls"])))
        return 1

    passed = 0
    for control in manifest["controls"]:
        name = control["name"]
        work = out / "work" / name
        overlay(source_root, work, out / "mutants" / (name + ".dfy"), control["file"])
        mutant = work / "crypto" / "NativeSampling.dfy"
        rc0, text0 = resolve(mutant, False)
        if rc0 != 0 or re.search(r"\bError\b", text0):
            failures.append(name)
            print("FAIL %-34s mutant does not resolve without the plugin (rc=%d): %s" % (name, rc0, text0.strip()[:300]))
            continue
        rc1, text1 = resolve(mutant, True)
        codes = sorted(set(re.findall(r"\bSMP\d{3}\b", text1)))
        reasons = []
        if rc1 == 0:
            reasons.append("plugin accepted the mutant")
        if OK_LINE in text1:
            reasons.append("printed the OK line")
        if "SMP999" in text1:
            reasons.append("internal checker fault")
        if control["code"] not in codes:
            reasons.append("expected %s, saw %s" % (control["code"], codes or "no SMP diagnostic"))
        if control["text"] not in text1:
            reasons.append("message fragment %r not found" % control["text"])
        if reasons:
            failures.append(name)
            print("FAIL %-34s %s\n     output: %s" % (name, "; ".join(reasons), text1.strip()[:400].replace("\n", "\n     ")))
        else:
            passed += 1
            first = next((l for l in text1.splitlines() if control["code"] in l), "")
            print("PASS %-34s [%s] %s" % (name, control["gate"], first.strip()[:200]))

    total = len(manifest["controls"])
    print("SAMPLING-CONTROLS passed=%d failed=%d total=%d" % (passed, len(failures), total))
    if failures:
        print("failed controls: " + ", ".join(failures))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
