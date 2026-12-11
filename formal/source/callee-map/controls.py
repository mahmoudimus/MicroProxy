"""Controls for the joint callee map.

Each source control applies one or more exact text edits (each `old` text must occur exactly once, or
exactly its stated count) to a copy of the Dafny inputs and must be rejected with its stated JCM code; registry and frozen-map controls
mutate those inputs instead. `unchanged-copy` must pass, so a control cannot succeed merely because
the copied tree is incomplete.
"""

import json
import shutil
from pathlib import Path

import policy

SOURCE_GLOBS = [('formal/crypto', '*.dfy'), ('formal/primitives', '**/*.dfy'), ('formal/dafny/hkdf', '*.dfy'),
                ('formal/source', 'SourceTrace.dfy'), ('formal/source/vocabulary', '*.dfy'),
                ('formal/source/callee-map', 'registry.json')]

KECCAK = 'formal/crypto/NativeKeccak.dfy'
SHAKE = 'formal/crypto/NativeShake.dfy'
CODEC = 'formal/crypto/NativeCodec.dfy'
POLY = 'formal/crypto/NativePolynomial.dfy'
HKDF = 'formal/dafny/hkdf/Hkdf.dfy'
MLKEM = 'formal/crypto/NativeMlKem.dfy'
SAMPLING = 'formal/crypto/NativeSampling.dfy'

CHI = '+ ST.Call(2,13,2) + ChiTrace() + ST.Call(3,11,2) + IotaTrace() }'

# (name, expected code, file, old, new) or (name, expected code, [(file, old, new, count), ...]); `old` must
# occur exactly once, or exactly `count` times when a count is given, and every occurrence is replaced.
SOURCE = [
    ('duplicate-id', 'JCM005', KECCAK,
     '+ ST.Call(3,22,1) + ConstantTrace(i as T.I)', '+ ST.Call(3,23,1) + ConstantTrace(i as T.I)'),
    ('root-under-two-ids', 'JCM006', KECCAK,
     '+ ST.Call(1,10,3) + SetLaneTrace(0) }', '+ ST.Call(1,25,3) + SetLaneTrace(0) }'),
    ('unresolved-target', 'JCM007', POLY,
     '{ ST.Ops(1,0,0,0,0,0,0) + ST.Call(1,1,1) + ST.Ops(1,2,1,0,0,1,1) }\n  ghost function FieldSubCallee',
     '{ ST.Ops(1,0,0,0,0,0,0) + ST.Call(1,77,1) + ST.Ops(1,2,1,0,0,1,1) }\n  ghost function FieldSubCallee'),
    ('wrong-namespace', 'JCM003', SHAKE,
     '+ ST.Call(3,1010,3) + K.SetLaneTrace(at/8) }', '+ ST.Call(3,1110,3) + K.SetLaneTrace(at/8) }'),
    ('unregistered-namespace', 'JCM003', SHAKE,
     '{ ST.Call(1,1017,5) + K.PermuteScratchTrace() }', '{ ST.Call(1,1917,5) + K.PermuteScratchTrace() }'),
    ('cross-component-local-label', 'JCM004', SHAKE,
     '+ ST.Call(3,1010,3) + K.SetLaneTrace(at/8) }', '+ ST.Call(3,10,3) + K.SetLaneTrace(at/8) }'),
    ('arity-mismatch', 'JCM009', CODEC,
     '    ST.Call(1,2,1) + WidthTrace(d) + ST.Branch(2,!S.Width(d as int)) +',
     '    ST.Call(1,2,2) + WidthTrace(d) + ST.Branch(2,!S.Width(d as int)) +'),
    ('summary-for-two-roots', 'JCM010', POLY,
     'ST.Call(401,4,2)\n    + FieldSubCallee()', 'ST.Call(401,4,2)\n    + FieldAddCallee()'),
    ('non-literal-target', 'JCM002', KECCAK,
     '+ ST.Call(4,23,1) + OffsetTrace(i as T.I)', '+ ST.Call(4,i,1) + OffsetTrace(i as T.I)'),
    ('local-label-out-of-range', 'JCM013', HKDF,
     '    EvCall(2,6,3) + ExtractTrace(hashLen,saltLen,ikmLen)', '    EvCall(2,106,3) + ExtractTrace(hashLen,saltLen,ikmLen)'),
    ('hkdf-duplicate-id', 'JCM005', HKDF,
     '    EvCall(1,3,3) + LabelInfoTrace(labelUnits,contextLen,length)',
     '    EvCall(1,4,3) + LabelInfoTrace(labelUnits,contextLen,length)'),
    ('stale-frozen-map-source-drift', 'JCM011', KECCAK, CHI, CHI[:-2] + ' + ST.Call(4,11,2) + IotaTrace() }'),
    ('raw-call-literal', 'JCM014', KECCAK, CHI, CHI[:-2] + ' + [1,9,1999,7] }'),
    ('raw-call-encode', 'JCM014', KECCAK, CHI, CHI[:-2] + ' + ST.O.Encode(ST.O.Call(9,1999,7)) }'),
    ('raw-call-literal-via-helper', 'JCM014', KECCAK, CHI,
     CHI[:-2] + ' + RawCallHelper() }\n  ghost function RawCallHelper(): seq<int> { var t := [0+1,9,1999,7]; t }'),
    ('raw-call-hkdf-literal', 'JCM014', HKDF,
     '    EvCall(2,6,3) + ExtractTrace(hashLen,saltLen,ikmLen)',
     '    EvCall(2,6,3) + ExtractTrace(hashLen,saltLen,ikmLen) + [13,9,1899,3]'),
    # Relabels both Copy call sites (every occurrence: function, method body and invariant) from 13 to 1,
    # so Polynomial's own label 1 names Copy while FieldAddCallee's inner label 1 means Field.ReduceOnce.
    ('summary-inner-label-shadowed', 'JCM015', [(POLY, 'ST.Call(408,13,1)', 'ST.Call(408,1,1)', 3),
                                                (POLY, 'ST.Call(412,13,1)', 'ST.Call(412,1,1)', 3)]),
    # The id classes registered after #223/#232 (Sampling 1200, JdkHash 1700, all of NativeMlKem 1400):
    # SamplePrefix's call of NativeSampling.Feed (function and method body) relabelled into Codec's namespace.
    ('sampling-wrong-namespace', 'JCM003', [(MLKEM, 'ST.Call(2,1203,2)', 'ST.Call(2,1303,2)', 2)]),
    # Cbd2's call of NativeCodec.PublicMod relabelled into Sampling's own namespace.
    ('sampling-callee-wrong-namespace', 'JCM003', [(SAMPLING, 'ST.Call(7,1311,2)', 'ST.Call(7,1211,2)', 2)]),
    # KeyGen and Decaps call NativeJdkHash.Expand under Hash's id 1701 (an extern {:axiom} binding).
    ('jdkhash-duplicate-id', 'JCM005', [(MLKEM, 'ST.Call(4,1702,1)', 'ST.Call(4,1701,1)', 4)]),
    # Arity counts non-ghost arguments: WipeBytePreservingKey(a, ghost dk) has arity 1, so recording the
    # ghost formal (arity 2) is rejected.
    ('mlkem-ghost-formal-arity', 'JCM009', [(MLKEM, 'ST.Call(15,38,1)', 'ST.Call(15,38,2)', 2)]),
    # The two key constructors share one local label.
    ('mlkem-constructor-shared-label', 'JCM005', [(MLKEM, 'ST.Call(2,46,3)', 'ST.Call(2,44,3)', 2)]),
    # The SecretKey constructor's Call is followed by PublicKey's init trace: label 46 then binds the
    # PublicKey constructor, which is already called under 44.
    ('mlkem-constructor-init-trace-swapped', 'JCM006',
     [(MLKEM, '+ ST.Call(2,46,3) + SecretKeyInitTrace()', '+ ST.Call(2,46,3) + PublicKeyInitTrace()', 2)]),
]


def registry_without_legacy(text):
    reg = json.loads(text)
    for c in reg['components']:
        c.pop('legacy_local_scopes', None)
    return json.dumps(reg)


def registry_shared_namespace(text):
    reg = json.loads(text)
    reg['partition']['Shake'] = reg['partition']['Keccak']
    return json.dumps(reg)


def registry_dropped_component(text, component='Field'):
    reg = json.loads(text)
    reg['components'] = [c for c in reg['components'] if c['component'] != component]
    return json.dumps(reg)


def registry_mlkem_select_only(text):
    reg = json.loads(text)
    for c in reg['components']:
        if c['component'] == 'MlKem':
            c['roots'] = ['Select']
    return json.dumps(reg)


# (name, expected code, registry mutator)
REGISTRY = [
    ('undeclared-legacy-scope', 'JCM004', registry_without_legacy),
    ('shared-namespace', 'JCM001', registry_shared_namespace),
    ('unregistered-callee-module', 'JCM008', registry_dropped_component),
    ('unregistered-jdkhash-module', 'JCM008', lambda text: registry_dropped_component(text, 'JdkHash')),
    ('unregistered-sampling-module', 'JCM008', lambda text: registry_dropped_component(text, 'Sampling')),
    # The pre-#232 root filter: the MlKem callers' local labels then name no root.
    ('mlkem-select-only-filter', 'JCM007', registry_mlkem_select_only),
]


def stale_map(text):
    data = json.loads(text)
    data['ids'] = data['ids'][1:]
    return policy.canonical(data)


def copy_inputs(root, dest):
    for base, pattern in SOURCE_GLOBS:
        for path in sorted((root / base).glob(pattern)):
            if path.is_file():
                target = dest / path.relative_to(root)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, target)


def run_all(check, root, work, frozen_text, expected_sha):
    results = []

    def record(name, expected, errors, note=''):
        codes = sorted({c for c, _ in errors})
        ok = (not errors) if expected is None else expected in codes
        results.append({'name': name, 'expected': expected, 'codes': codes, 'rejected_as_intended': ok,
                        'first_error': errors[0][1][:400] if errors else None, 'note': note})
        print(f'CALLEE-MAP-CONTROL {name}: expected={expected} got={codes} {"ok" if ok else "FAILED"}')

    base = work / 'unchanged-copy'
    copy_inputs(root, base)
    _, errors = check(base, base / 'work', frozen_text=frozen_text, expected_sha=expected_sha)
    record('unchanged-copy', None, errors)

    for name, code, *spec in SOURCE:
        edits = spec[0] if len(spec) == 1 else [tuple(spec) + (1,)]
        tree = work / name
        copy_inputs(root, tree)
        bad = None
        for rel, old, new, count in edits:
            path = tree / rel
            text = path.read_text()
            if text.count(old) != count:
                bad = f'edit text occurs {text.count(old)} times in {rel}, expected {count}'
                break
            path.write_text(text.replace(old, new))
        if bad:
            record(name, code, [('CONTROL', bad)])
            shutil.rmtree(tree)
            continue
        try:
            _, errors = check(tree, tree / 'work', frozen_text=frozen_text, expected_sha=expected_sha)
        except RuntimeError as exc:
            errors = [('EXTRACT', str(exc))]
        record(name, code, errors)
        shutil.rmtree(tree)

    reg_text = (root / 'formal/source/callee-map/registry.json').read_text()
    for name, code, mutate in REGISTRY:
        _, errors = check(base, base / ('work-' + name), registry_text=mutate(reg_text), frozen_text=frozen_text,
                          expected_sha=expected_sha)
        record(name, code, errors)

    stale = stale_map(frozen_text)
    _, errors = check(base, base / 'work-stale', frozen_text=stale, expected_sha=policy.sha256_text(stale))
    record('stale-frozen-map', 'JCM011', errors, 'frozen map with one id removed, pin renewed to match it')
    _, errors = check(base, base / 'work-pin', frozen_text=frozen_text, expected_sha='0' * 64)
    record('frozen-map-pin-mismatch', 'JCM012', errors)
    shutil.rmtree(base)
    return results
