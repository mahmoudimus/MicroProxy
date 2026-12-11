"""Extract, check and freeze the joint callee map of the source-trace modules.

1. builds the `CalleeMapExtract` resolved-AST plugin outside the checkout;
2. runs `dafny resolve` once per registry unit with the plugin and collects every traced root and
   every Call-marker occurrence with the callee it is bound to;
3. applies policy.py: namespace partition, one root per global id, one id per root, every label
   resolved in its scope, arities, legacy component-local scopes;
4. compares the result byte for byte with the frozen `callee-map.json`, whose SHA-256 is pinned by
   the caller (`--expected-map-sha256`); any drift fails;
5. runs the controls (controls.py): each mutates one source line, the registry or the frozen map,
   and must be rejected with its stated JCM code.

`--freeze` writes a fresh `callee-map.json` instead of steps 4-5 (review the diff before committing).
`OUT/report.json` records `qualification: false`: the map is a whole-call-graph label identity check
over trusted tooling, not a noninterference, refinement or timing result.
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
import policy  # noqa: E402

REGISTRY = 'formal/source/callee-map/registry.json'
FROZEN = 'formal/source/callee-map/callee-map.json'


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(cmd, log, cwd, env=None):
    proc = subprocess.run([str(c) for c in cmd], cwd=cwd, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True)
    Path(log).write_text(proc.stdout)
    return proc.returncode, proc.stdout


def build(dafny, dotnet_args, out):
    src = out / 'checker-src'
    shutil.copytree(HERE / 'checker', src, ignore=shutil.ignore_patterns('obj', 'bin'))
    project = src / 'CalleeMapExtract.csproj'
    built = out / 'checker-bin'
    code, text = run(['dotnet', 'build', project, '-c', 'Release', '-o', built, '-nologo', '-v:q',
                      '-p:DafnyHome=' + str(Path(dafny).parent), '-p:ImportDirectoryBuildProps=false',
                      '-p:ImportDirectoryBuildTargets=false', *dotnet_args], out / 'checker-build.log', src)
    dll = built / 'CalleeMapExtract.dll'
    if code != 0 or not dll.is_file():
        raise SystemExit('callee-map extractor build failed\n' + text[-3000:])
    return dll, {'source_sha256': {p.name: sha(p) for p in (project, src / 'CalleeMapExtract.cs')},
                 'assembly_sha256': sha(dll)}


def extract(dafny, dll, registry, source_root, work):
    """One `dafny resolve` per unit; returns the extractor documents."""
    work.mkdir(parents=True, exist_ok=True)
    docs = []
    for unit in registry['units']:
        comps = [c for c in registry['components'] if c['unit'] == unit['entry']]
        if not comps:
            continue
        name = Path(unit['entry']).stem
        out = work / f'extract-{name}.json'
        env = dict(os.environ)
        env.update({
            'CALLEE_MAP_MODULES': ','.join(c['module'] for c in comps),
            'CALLEE_MAP_MARKERS': ','.join(unit['markers']),
            'CALLEE_MAP_EVENTS': ','.join(unit['events']),
            'CALLEE_MAP_ROOTS': ';'.join(c['module'] + ':' + '|'.join(c['roots']) for c in comps if c.get('roots')),
            'CALLEE_MAP_CALL_TAG': str(unit['call_tag']),
            'CALLEE_MAP_CALL_CTORS': ','.join(unit.get('call_constructors', [])),
            'CALLEE_MAP_OUT': str(out),
        })
        code, text = run([dafny, 'resolve', unit['entry'], '--plugin', dll], work / f'resolve-{name}.log',
                         source_root, env)
        ok = [l for l in text.splitlines() if l.startswith('CALLEE-MAP-EXTRACT OK:')]
        if code != 0 or len(ok) != 1 or not out.is_file():
            raise RuntimeError(f'extraction failed for {unit["entry"]} (exit {code})\n' + text[-3000:])
        docs.append(json.loads(out.read_text()))
    return docs


def check(dafny, dll, source_root, work, registry_text=None, frozen_text=None, expected_sha=None):
    """Return (map or None, [(code, message)]) for one source tree."""
    registry_text = registry_text if registry_text is not None else (source_root / REGISTRY).read_text()
    registry = json.loads(registry_text)
    errors = policy.validate_registry(registry)
    if errors:
        return None, errors
    docs = extract(dafny, dll, registry, source_root, work)
    try:
        fresh = policy.build_map(registry, docs)
    except policy.MapError as exc:
        return None, exc.errors
    if frozen_text is None:
        return fresh, []
    return fresh, policy.compare_frozen(fresh, frozen_text, expected_sha)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--dafny', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--expected-map-sha256', help='pinned SHA-256 of the frozen callee-map.json')
    parser.add_argument('--freeze', action='store_true', help='write a fresh callee-map.json and stop')
    parser.add_argument('--dotnet-arg', action='append', default=[],
                        help='extra dotnet build property, e.g. a local targeting-pack root')
    args = parser.parse_args()
    if not args.freeze and not args.expected_map_sha256:
        parser.error('--expected-map-sha256 is required unless --freeze')
    out = args.output.resolve()
    if out.exists():
        raise SystemExit('output already exists')
    out.mkdir(parents=True)
    dll, build_info = build(args.dafny, args.dotnet_arg, out)

    if args.freeze:
        fresh, errors = check(args.dafny, dll, ROOT, out / 'current')
        if errors:
            raise SystemExit('callee map rejected:\n' + '\n'.join(f'{c} {m}' for c, m in errors))
        text = policy.canonical(fresh)
        (ROOT / FROZEN).write_text(text)
        print('froze', FROZEN, 'sha256', policy.sha256_text(text))
        return

    frozen_text = (ROOT / FROZEN).read_text()
    fresh, errors = check(args.dafny, dll, ROOT, out / 'current', frozen_text=frozen_text,
                          expected_sha=args.expected_map_sha256)
    report = {'schema': 'microproxy.callee-map-replay/1', 'qualification': False, 'extractor': build_info,
              'frozen_sha256': policy.sha256_text(frozen_text), 'errors': errors}
    if fresh is not None:
        (out / 'callee-map.fresh.json').write_text(policy.canonical(fresh))
        report.update({'ids': len(fresh['ids']), 'uncalled_roots': len(fresh['uncalled_roots']),
                       'occurrences': fresh['occurrence_count'],
                       'cross_component_edges': len(fresh['cross_component_edges'])})
    if errors:
        (out / 'report.json').write_text(json.dumps(report, indent=1, sort_keys=True) + '\n')
        raise SystemExit('callee map rejected:\n' + '\n'.join(f'{c} {m}' for c, m in errors))
    print(f'CALLEE-MAP OK: ids={report["ids"]} uncalled_roots={report["uncalled_roots"]} '
          f'occurrences={report["occurrences"]} edges={report["cross_component_edges"]} '
          f'sha256={report["frozen_sha256"]} qualification=false')

    import controls
    results = controls.run_all(lambda root, work, **kw: check(args.dafny, dll, root, work, **kw),
                               ROOT, out / 'controls', frozen_text, args.expected_map_sha256)
    report['controls'] = results
    failed = [r for r in results if not r['rejected_as_intended']]
    (out / 'report.json').write_text(json.dumps(report, indent=1, sort_keys=True) + '\n')
    print(f'CALLEE-MAP-CONTROLS passed={len(results) - len(failed)} failed={len(failed)}')
    if failed:
        raise SystemExit('controls not rejected as intended: ' + ', '.join(r['name'] for r in failed))


if __name__ == '__main__':
    main()
