"""Fresh current-source replay for the NativeSampling / NativeJdkHash source-trace component.

Runs on the current checkout:

1. verifies the instrumented NativeSampling source, its two-run harness, its public domain and the
   NativeMlKem composition that binds the new ghost results;
2. regenerates the delivered Java from formal/crypto/NativeMlKem.dfy and requires it to equal the
   committed quic/src/main/java/.../verifiedcrypto tree byte for byte (the traces are ghost-only);
3. runs secrecy controls: mutants whose trace depends on a secret value must make the two-run harness
   fail exactly at its `assert t1 == t2`, not with a parse/resolution error; release-necessity controls
   drop one released equality from a harness precondition and must fail the same way, which shows the
   released value is really observed;
4. builds the resolved-AST coverage checker, runs it on the real sources and requires all of its
   single-mutation controls to be rejected.

This script reports `qualification: false`: it does not establish Java refinement, delivery of a released
artifact, physical timing (of the JVM or of the JDK SHA-3 provider) or independent review.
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
# guard. At 30 s it failed proofs that fit the resource limit whenever the machine was loaded: main's
# NativeMlKem.Decaps (largest batch 9.17M RU, 18% of the limit) timed out on a CI runner (PR #182), and on
# this tree, whose largest Decaps batch is 12,549,240 RU (25.1% of the limit; Decaps sum +5.04% over main),
# 5 Decaps batches timed out at 30 s on haskell at load average 34-51. A time-out is a failure, never an
# acceptance, so the longer guard admits nothing the resource limit would not.
BASE = ['--verification-time-limit', '600', '--resource-limit', '50000000']
KERNEL = [*BASE, '--solver-option', 'O:smt.case_split=0']
FLAGS = KERNEL
VERIFY = [
    (['formal/crypto/NativeSampling.dfy'], None, KERNEL),
    (['formal/source/sampling/NativeSamplingTraceHarness.dfy'], 'NativeSamplingTraceHarness', KERNEL),
    (['formal/crypto/native_sampling_domain.dfy'], None, KERNEL),
    (['formal/crypto/NativeMlKem.dfy', 'formal/crypto/NativeJdkHash.dfy', 'formal/crypto/native_kem_domain.dfy'], None, BASE),
]
DELIVERED = 'quic/src/main/java/io/github/mahmoudimus/quic/internal/verifiedcrypto'
NAMESPACE = 'io.github.mahmoudimus.quic.internal.verifiedcrypto'

# Source controls faithfully record one secret-dependent observation in a method body (on every return
# path) and in its postcondition, so the method still verifies while the two-run harness equality must break.
# Harness controls drop one released equality from a Check precondition: the trace really depends on that
# released value. Every `old` text must occur exactly once in its file.
SAMPLING = 'formal/crypto/NativeSampling.dfy'
HASH = 'formal/crypto/NativeJdkHash.dfy'
HARNESS = 'formal/source/sampling/NativeSamplingTraceHarness.dfy'
SECRET_A = 'ST.Branch(32,a.Length > 0 && a[0] == 7)'
SECRET_B = 'ST.Read(14,1,b[0] as int)'
SECRET_F = 'ST.Branch(32,b.Length > 0 && b[0] == 1)'
CONTROLS = [
    ('isprefix-branch-on-coefficient', 'CheckIsPrefix', SAMPLING, 'NativeSampling.IsPrefix.', [
        ('    ensures trace == IsPrefixTrace(a.Length,N.FirstInvalid(T.Ints(a)),FirstNegative(T.Ints(a)))\n',
         '    ensures trace == IsPrefixTrace(a.Length,N.FirstInvalid(T.Ints(a)),FirstNegative(T.Ints(a))) + ' + SECRET_A + '\n'),
        ('{ ok := false; reveal IsPrefixTrace(); return; }',
         '{ ok := false; trace := trace + ' + SECRET_A + '; reveal IsPrefixTrace(); return; }'),
        ('        ok := false;\n        reveal IsPrefixTrace();',
         '        ok := false;\n        trace := trace + ' + SECRET_A + ';\n        reveal IsPrefixTrace();'),
        ('    ok := true;\n    reveal IsPrefixTrace();',
         '    ok := true;\n    trace := trace + ' + SECRET_A + ';\n    reveal IsPrefixTrace();')]),
    ('cbd2-read-indexed-by-secret-byte', 'CheckCbd2', SAMPLING, 'NativeSampling.Cbd2.', [
        ('    ensures trace == Cbd2Trace()\n', '    ensures trace == Cbd2Trace() + ' + SECRET_B + '\n'),
        ('    trace := trace + ST.LoopCheck(4,false,256);\n',
         '    trace := trace + ST.LoopCheck(4,false,256) + ' + SECRET_B + ';\n')]),
    ('feed-branch-on-stream-byte', 'CheckFeed', SAMPLING, 'NativeSampling.Feed.', [
        ('AcceptPattern(T.Bytes(b)))\n  {', 'AcceptPattern(T.Bytes(b))) + ' + SECRET_F + '\n  {'),
        ('{ r := InvalidPrefix; reveal FeedTrace(); return; }',
         '{ r := InvalidPrefix; trace := trace + ' + SECRET_F + '; reveal FeedTrace(); return; }'),
        ('{ r := InvalidBlockLength; reveal FeedTrace(); return; }',
         '{ r := InvalidBlockLength; trace := trace + ' + SECRET_F + '; reveal FeedTrace(); return; }'),
        ('      r := Full(a,off);\n      reveal FeedTrace();',
         '      r := Full(a,off);\n      trace := trace + ' + SECRET_F + ';\n      reveal FeedTrace();'),
        ('    r := NeedMore(partial,off);\n    reveal FeedTrace();',
         '    r := NeedMore(partial,off);\n    trace := trace + ' + SECRET_F + ';\n    reveal FeedTrace();')]),
    ('hash-trace-of-input-byte', 'CheckHash', HASH, None, [
        ('    ensures trace == HashTrace(input.Length)\n',
         '    ensures trace == HashTrace(input.Length) + (if input.Length > 0 && input[0] == 0 then [1] else [])\n')]),
    ('expand-trace-of-input-byte', 'CheckExpand', HASH, None, [
        ('    ensures trace == ExpandTrace(input.Length)\n',
         '    ensures trace == ExpandTrace(input.Length) + (if input.Length > 0 && input[0] == 0 then [1] else [])\n')]),
    ('release-needed-isprefix-first-invalid', 'CheckIsPrefix', HARNESS, None, [
        ('    requires N.FirstInvalid(T.Ints(a1)) == N.FirstInvalid(T.Ints(a2))\n    requires X.FirstNegative(T.Ints(a1)) == X.FirstNegative(T.Ints(a2))\n  {\n    var ok1',
         '    requires X.FirstNegative(T.Ints(a1)) == X.FirstNegative(T.Ints(a2))\n  {\n    var ok1'),
        # The released ok result depends on the same index; its assertion is dropped so that the
        # only possible failure is the two-run trace equality.
        ('    assert t1 == t2;\n    assert ok1 == ok2;\n', '    assert t1 == t2;\n')]),
    ('release-needed-isprefix-negative', 'CheckIsPrefix', HARNESS, None, [
        ('    requires N.FirstInvalid(T.Ints(a1)) == N.FirstInvalid(T.Ints(a2))\n    requires X.FirstNegative(T.Ints(a1)) == X.FirstNegative(T.Ints(a2))\n  {\n    var ok1',
         '    requires N.FirstInvalid(T.Ints(a1)) == N.FirstInvalid(T.Ints(a2))\n  {\n    var ok1')]),
    ('release-needed-feed-pattern', 'CheckFeed', HARNESS, None, [
        ('    requires X.AcceptPattern(T.Bytes(b1)) == X.AcceptPattern(T.Bytes(b2))\n  {\n    var r1, t1 := X.Feed(c1,b1);',
         '  {\n    var r1, t1 := X.Feed(c1,b1);')]),
    ('release-needed-sampler-pattern', 'CheckFeedSampler', HARNESS, None, [
        ('    requires c1.Length == 0 && c2.Length == 0 && b1.Length == 840 && b2.Length == 840\n    requires X.AcceptPattern(T.Bytes(b1)) == X.AcceptPattern(T.Bytes(b2))\n',
         '    requires c1.Length == 0 && c2.Length == 0 && b1.Length == 840 && b2.Length == 840\n')]),
    ('release-needed-hash-length', 'CheckHash', HARNESS, None, [
        ('  method CheckHash(i1: array<bv8>, i2: array<bv8>)\n    requires i1.Length == i2.Length\n',
         '  method CheckHash(i1: array<bv8>, i2: array<bv8>)\n')]),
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


def failed_at_two_run_assertion(harness_text, check, output):
    """The control must break exactly the `assert t1 == t2;` of its Check method: the only failure reported
    is `assertion might not hold` at that line."""
    lines = harness_text.splitlines()
    start = next(i for i, l in enumerate(lines) if re.match(r'\s*method ' + check + r'\(', l))
    target = next(i + 1 for i in range(start, len(lines)) if lines[i].strip() == 'assert t1 == t2;')
    errors = re.findall(r'(\S+)\((\d+),\d+\): Error: (.*)', output)
    return bool(errors) and all(f.endswith('NativeSamplingTraceHarness.dfy') and int(n) == target and
                                m.startswith('assertion might not hold') for f, n, m in errors)


def controls(dafny, z3, cores, out, root):
    results = []
    for name, check, target, method, edits in CONTROLS:
        mutant = (root / target).read_text()
        for old, new in edits:
            if mutant.count(old) != 1:
                raise SystemExit('control anchor drifted: ' + name + ': ' + old.strip())
            mutant = mutant.replace(old, new)
        work = Path(tempfile.mkdtemp(prefix='ctl-' + name + '-', dir=out))
        shutil.copytree(root / 'formal', work / 'formal')
        (work / target).write_text(mutant)
        code, text = run([dafny, 'resolve', HARNESS], out / (name + '-resolve.log'), work)
        if code != 0:
            raise SystemExit('control does not resolve (would count a parse failure): ' + name + '\n' + text[-2000:])
        body_verified = None
        if method:
            # The mutated method itself must still verify, so the harness failure is the noninterference break.
            # (Its callers compose the old trace function and are not re-verified here.)
            code, body = run([dafny, 'verify', target, '--filter-symbol', method, '--cores', str(cores),
                              '--solver-path', z3, *FLAGS], out / (name + '-body.log'), work)
            if code != 0:
                raise SystemExit('control mutant body does not verify: ' + name + '\n' + body[-2000:])
            body_verified = True
        harness_text = (work / HARNESS).read_text()
        code, text = run([dafny, 'verify', HARNESS, '--filter-symbol', 'NativeSamplingTraceHarness.' + check + '.',
                          '--cores', str(cores), '--solver-path', z3, *FLAGS], out / (name + '-verify.log'), work)
        failed = failed_at_two_run_assertion(harness_text, check, text)
        results.append({'control': name, 'check': check, 'mutated': target, 'body_verified': body_verified,
                        'exit': code, 'failed_as_intended': failed})
        shutil.rmtree(work)
        if not failed:
            raise SystemExit('control did not fail as intended: ' + name + '\n' + text[-2000:])
    return results


METHOD_ROOTS = {'NativeSampling.IsPrefix', 'NativeSampling.Cbd2', 'NativeSampling.Feed', 'NativeJdkHash.Hash',
                'NativeJdkHash.Expand'}
MIN_CONTROLS = 79


def coverage(dafny, dotnet_args, out, root):
    """Build the resolved-AST coverage checker outside the checkout, run it on the real source, then require
    every single-mutation control to be rejected for its intended reason."""
    src = out / 'checker-src'
    for rel in ('formal/source/sampling/checker', 'formal/source/keccak/encoder'):
        shutil.copytree(root / rel, src / rel, ignore=shutil.ignore_patterns('obj', 'bin'))
    project = src / 'formal/source/sampling/checker/SamplingMethodCoverage.csproj'
    built = out / 'checker-bin'
    code, text = run(['dotnet', 'build', project, '-c', 'Release', '-o', built, '-nologo', '-v:q',
                      '-p:DafnyHome=' + str(Path(dafny).parent), '-p:ImportDirectoryBuildProps=false',
                      '-p:ImportDirectoryBuildTargets=false', *dotnet_args], out / 'checker-build.log', src)
    dll = built / 'SamplingMethodCoverage.dll'
    if code != 0 or not dll.is_file():
        raise SystemExit('coverage checker build failed\n' + text[-3000:])
    code, text = run([dafny, 'resolve', 'formal/crypto/NativeSampling.dfy', 'formal/crypto/NativeJdkHash.dfy', '--plugin', dll],
                     out / 'coverage.log', root)
    roots = set(re.findall(r'^SAMPLING-METHOD-COVERAGE ROOT OK: (\S+)', text, re.M))
    ok = [l for l in text.splitlines() if l.startswith('SAMPLING-METHOD-COVERAGE OK:')]
    if code != 0 or roots != METHOD_ROOTS or len(ok) != 1 or 'qualification=false' not in ok[0]:
        raise SystemExit('coverage checker rejected the real source\n' + text[-3000:])
    shutil.copytree(root / 'formal', out / 'controls-src/formal')
    code, text = run([sys.executable, '-I', '-B', root / 'formal/source/sampling/controls/run_controls.py',
                      '--dafny', dafny, '--plugin', dll, '--source-root', out / 'controls-src/formal',
                      '--output', out / 'controls'], out / 'controls.log', root)
    shutil.rmtree(out / 'controls-src')
    summary_line = [l for l in text.splitlines() if l.startswith('SAMPLING-CONTROLS ')]
    if code != 0 or not summary_line or ' failed=0 ' not in summary_line[-1] + ' ':
        raise SystemExit('coverage controls failed\n' + text[-3000:])
    passed = int(re.search(r'passed=(\d+)', summary_line[-1]).group(1))
    if passed < MIN_CONTROLS:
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
    report = {'schema': 'microproxy.sampling-source-traces/1', 'qualification': False,
              'verified': verify(args.dafny, args.z3, args.cores, out, ROOT),
              'generated_java': generated_identity(args.dafny, out, ROOT),
              'secrecy_controls': controls(args.dafny, args.z3, args.cores, out, ROOT),
              'coverage': coverage(args.dafny, args.dotnet_arg, out, ROOT),
              'outstanding': ['Java refinement', 'released-artifact delivery', 'physical JVM timing',
                              'JDK SHA-3 provider timing (outside the claim)', 'independent review']}
    (out / 'report.json').write_text(json.dumps(report, indent=1, sort_keys=True) + '\n')
    print(json.dumps({k: report[k] for k in ('schema', 'qualification', 'generated_java')}, sort_keys=True))
    print('controls failed as intended:', sum(r['failed_as_intended'] for r in report['secrecy_controls']),
          '/', len(report['secrecy_controls']))


if __name__ == '__main__':
    main()
