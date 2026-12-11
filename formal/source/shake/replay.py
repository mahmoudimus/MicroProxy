"""Fresh current-source replay for the NativeShake source-trace component.

Runs on the current checkout (not the historical Baf scope):

1. verifies the instrumented NativeShake source, its two-run harness and every changed caller;
2. regenerates the delivered Java from formal/crypto/NativeMlKem.dfy and requires it to equal the
   committed quic/src/main/java/.../verifiedcrypto tree byte for byte (the traces are ghost-only);
3. runs secrecy controls: mutants whose trace depends on a secret byte must make the two-run harness
   fail with a verification error, not a parse/resolution error;
4. builds the resolved-AST coverage checker, runs it on the real source and requires all of its
   single-mutation controls to be rejected.

This script reports `qualification: false`: it does not establish Java refinement, delivery of a released
artifact, physical timing or independent review.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
# Flags follow formal/crypto/native_kem_checks.py: native kernels use smt.case_split=0, the owned ML-KEM
# composition (NativeMlKem + NativeJdkHash + native_kem_domain) uses the plain composition flags.
# The 50M resource limit is the bound: it does not depend on the machine. The wall-clock limit is only a hang
# guard. At 30 s it failed proofs that fit the resource limit whenever the machine was loaded: NativeMlKem.Decaps
# (largest batch 9.17M RU, 18% of the limit) timed out on a CI runner (PR #182, NativeMlKem.dfy unchanged from
# main), and NativeCodec.LowBits on a host with load average 33. A time-out is a failure, never an acceptance,
# so the longer guard admits nothing the resource limit would not.
BASE = ['--verification-time-limit', '600', '--resource-limit', '50000000']
KERNEL = [*BASE, '--solver-option', 'O:smt.case_split=0']
FLAGS = KERNEL
VERIFY = [
    (['formal/crypto/NativeShake.dfy'], None, KERNEL),
    (['formal/source/shake/NativeShakeTraceHarness.dfy'], 'NativeShakeTraceHarness', KERNEL),
    (['formal/source/ShakeOwnership.dfy'], None, KERNEL),
    (['formal/crypto/native_shake_domain.dfy'], None, KERNEL),
    (['formal/crypto/NativeMlKem.dfy', 'formal/crypto/NativeJdkHash.dfy', 'formal/crypto/native_kem_domain.dfy'], None, BASE),
]
DELIVERED = 'quic/src/main/java/io/github/mahmoudimus/quic/internal/verifiedcrypto'
NAMESPACE = 'io.github.mahmoudimus.quic.internal.verifiedcrypto'

# Each control faithfully records one secret-dependent observation in a method body and its postcondition,
# so the method still verifies while the two-run harness equality must break. Every `old` text must occur
# exactly once in NativeShake.dfy.
CONTROLS = [
    ('absorb-secret-indexed-read', 'CheckAbsorbOne', 'AbsorbOne', [
        ('      ensures trace == AbsorbOneTrace(old(position),rate)\n',
         '      ensures trace == AbsorbOneTrace(old(position),rate) + ST.Read(9,0,(value as int)%25)\n'),
        ('      S.AbsorbOneEquation(before,value);\n',
         '      S.AbsorbOneEquation(before,value);\n      trace := trace + ST.Read(9,0,(value as int)%25);\n')]),
    ('next-branch-on-lane', 'CheckNext', 'Next', [
        ('      ensures trace == NextTrace(old(position) as int,rate as int)\n',
         '      ensures trace == NextTrace(old(position) as int,rate as int) + ST.Branch(9,old(lanes[0]) == 0)\n'),
        ('      S.NextEquation(before);\n',
         '      S.NextEquation(before);\n      trace := trace + ST.Branch(9,before.lanes[0] == 0);\n')]),
    ('xorbyte-secret-indexed-read', 'CheckXorByte', 'XorByte', [
        ('      ensures trace == XorByteTrace(at)\n',
         '      ensures trace == XorByteTrace(at) + ST.Read(9,0,(value as int)%25)\n'),
        ('      trace := trace + ST.Call(3,1010,3) + setLaneTrace;\n',
         '      trace := trace + ST.Call(3,1010,3) + setLaneTrace + ST.Read(9,0,(value as int)%25);\n')]),
]


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(argv, log, cwd):
    proc = subprocess.run([str(a) for a in argv], cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          timeout=7200)
    Path(log).write_bytes(proc.stdout)
    return proc.returncode, proc.stdout.decode(errors='replace')


def summary(text):
    lines = [l for l in text.splitlines() if l.startswith('Dafny program verifier finished')]
    return lines[-1] if lines else ''


def verify(dafny, z3, cores, out, root):
    rows = []
    for files, symbol, flags in VERIFY:
        label = Path(files[0]).stem
        argv = [dafny, 'verify', *files, '--cores', str(cores), '--solver-path', z3, *flags,
                '--log-format', 'csv;LogFileName=' + str(out / (label + '.csv'))]
        if symbol:
            argv += ['--filter-symbol', symbol]
        code, text = run(argv, out / (label + '.log'), root)
        rows.append({'files': {f: sha(root / f) for f in files}, 'filter': symbol, 'flags': flags,
                     'exit': code, 'summary': summary(text)})
        if code != 0 or ' 0 errors' not in summary(text) or 'time out' in summary(text):
            raise SystemExit('verification failed: ' + ' '.join(files) + '\n' + text[-3000:])
    return rows


def generated_identity(dafny, out, root):
    gen = out / 'generated'
    code, text = run([dafny, 'translate', 'java', 'formal/crypto/NativeMlKem.dfy', '--no-verify',
                      '--outer-module', NAMESPACE, '--output', gen / 'NativeCrypto'], out / 'translate.log', root)
    if code != 0:
        raise SystemExit('translation failed\n' + text[-3000:])
    produced = gen / 'NativeCrypto-java' / NAMESPACE.replace('.', '/')
    committed = root / DELIVERED
    a = {p.relative_to(produced).as_posix(): sha(p) for p in produced.rglob('*') if p.is_file()}
    b = {p.relative_to(committed).as_posix(): sha(p) for p in committed.rglob('*') if p.is_file()}
    if a != b:
        diff = sorted(set(a.items()) ^ set(b.items()))[:20]
        raise SystemExit('generated Java differs from the committed delivered sources: ' + json.dumps(diff))
    return {'files': len(a), 'tree_sha256': hashlib.sha256(json.dumps(sorted(a.items())).encode()).hexdigest()}


def controls(dafny, z3, cores, out, root):
    results = []
    source = (root / 'formal/crypto/NativeShake.dfy').read_text()
    harness = 'formal/source/shake/NativeShakeTraceHarness.dfy'
    for name, check, method, edits in CONTROLS:
        mutant = source
        for old, new in edits:
            if mutant.count(old) != 1:
                raise SystemExit('control anchor drifted: ' + name + ': ' + old.strip())
            mutant = mutant.replace(old, new)
        work = Path(tempfile.mkdtemp(prefix='ctl-' + name + '-', dir=out))
        shutil.copytree(root / 'formal', work / 'formal')
        (work / 'formal/crypto/NativeShake.dfy').write_text(mutant)
        code, text = run([dafny, 'resolve', harness], out / (name + '-resolve.log'), work)
        if code != 0:
            raise SystemExit('control does not resolve (would count a parse failure): ' + name + '\n' + text[-2000:])
        # The mutated method itself must still verify, so the harness failure is the noninterference break.
        # (Its callers compose the old trace function and are not re-verified here.)
        code, body = run([dafny, 'verify', 'formal/crypto/NativeShake.dfy', '--filter-symbol', 'NativeShake.Sponge.' + method + '.',
                          '--cores', str(cores), '--solver-path', z3, *FLAGS], out / (name + '-body.log'), work)
        if code != 0:
            raise SystemExit('control mutant body does not verify: ' + name + '\n' + body[-2000:])
        code, text = run([dafny, 'verify', harness, '--filter-symbol', 'NativeShakeTraceHarness.' + check,
                          '--cores', str(cores), '--solver-path', z3, *FLAGS], out / (name + '-verify.log'), work)
        failed = code != 0 and 'assertion might not hold' in text
        results.append({'control': name, 'check': check, 'body_verified': True, 'exit': code,
                        'failed_as_intended': failed})
        shutil.rmtree(work)
        if not failed:
            raise SystemExit('control did not fail as intended: ' + name + '\n' + text[-2000:])
    return results


METHOD_ROOTS = {'NativeShake.Xof', 'NativeShake.Sponge.constructor', 'NativeShake.Sponge.XorByte',
                'NativeShake.Sponge.Permute', 'NativeShake.Sponge.AbsorbOne', 'NativeShake.Sponge.Update',
                'NativeShake.Sponge.Start', 'NativeShake.Sponge.Next', 'NativeShake.Sponge.Read',
                'NativeShake.Sponge.Destroy'}


def coverage(dafny, dotnet_args, out, root):
    """Build the resolved-AST coverage checker outside the checkout, run it on the real source, then require
    every single-mutation control to be rejected for its intended reason."""
    src = out / 'checker-src'
    for rel in ('formal/source/shake/checker', 'formal/source/keccak/encoder'):
        shutil.copytree(root / rel, src / rel, ignore=shutil.ignore_patterns('obj', 'bin'))
    project = src / 'formal/source/shake/checker/ShakeMethodCoverage.csproj'
    built = out / 'checker-bin'
    code, text = run(['dotnet', 'build', project, '-c', 'Release', '-o', built, '-nologo', '-v:q',
                      '-p:DafnyHome=' + str(Path(dafny).parent), '-p:ImportDirectoryBuildProps=false',
                      '-p:ImportDirectoryBuildTargets=false', *dotnet_args], out / 'checker-build.log', src)
    dll = built / 'ShakeMethodCoverage.dll'
    if code != 0 or not dll.is_file():
        raise SystemExit('coverage checker build failed\n' + text[-3000:])
    code, text = run([dafny, 'resolve', 'formal/crypto/NativeShake.dfy', '--plugin', dll],
                     out / 'coverage.log', root)
    roots = set(re.findall(r'^SHAKE-METHOD-COVERAGE ROOT OK: (\S+)', text, re.M))
    ok = [l for l in text.splitlines() if l.startswith('SHAKE-METHOD-COVERAGE OK:')]
    if code != 0 or roots != METHOD_ROOTS or len(ok) != 1 or 'qualification=false' not in ok[0]:
        raise SystemExit('coverage checker rejected the real source\n' + text[-3000:])
    shutil.copytree(root / 'formal', out / 'controls-src/formal')
    code, text = run([sys.executable, '-I', '-B', root / 'formal/source/shake/controls/run_controls.py',
                      '--dafny', dafny, '--plugin', dll, '--source-root', out / 'controls-src/formal',
                      '--output', out / 'controls'], out / 'controls.log', root)
    shutil.rmtree(out / 'controls-src')
    summary_line = [l for l in text.splitlines() if l.startswith('SHAKE-CONTROLS ')]
    if code != 0 or not summary_line or ' failed=0 ' not in summary_line[-1] + ' ':
        raise SystemExit('coverage controls failed\n' + text[-3000:])
    passed = int(re.search(r'passed=(\d+)', summary_line[-1]).group(1))
    if passed < 34:
        raise SystemExit('fewer coverage controls than reviewed: ' + summary_line[-1])
    return {'checker_sha256': {p.name: sha(p) for p in (project, project.with_suffix('.cs'))},
            'assembly_sha256': sha(dll), 'roots': sorted(roots), 'result': ok[0], 'controls': summary_line[-1]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dafny', type=Path, required=True)
    parser.add_argument('--z3', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--cores', type=int, default=2)
    parser.add_argument('--dotnet-arg', action='append', default=[],
                        help='extra dotnet build property, e.g. a local targeting-pack root')
    args = parser.parse_args()
    out = args.output.resolve()
    if out.exists():
        raise SystemExit('output already exists')
    out.mkdir(parents=True)
    report = {'schema': 'microproxy.shake-source-traces/1', 'qualification': False,
              'verified': verify(args.dafny, args.z3, args.cores, out, ROOT),
              'generated_java': generated_identity(args.dafny, out, ROOT),
              'secrecy_controls': controls(args.dafny, args.z3, args.cores, out, ROOT),
              'coverage': coverage(args.dafny, args.dotnet_arg, out, ROOT),
              'outstanding': ['Java refinement', 'released-artifact delivery',
                              'physical JVM timing', 'independent review']}
    (out / 'report.json').write_text(json.dumps(report, indent=1, sort_keys=True) + '\n')
    print(json.dumps({k: report[k] for k in ('schema', 'qualification', 'generated_java')}, sort_keys=True))
    print('controls failed as intended:', sum(r['failed_as_intended'] for r in report['secrecy_controls']),
          '/', len(report['secrecy_controls']))


if __name__ == '__main__':
    main()
