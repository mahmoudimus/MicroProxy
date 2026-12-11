"""Recompute the supplementary bytecode residual inventory against the joint callee map.

Inputs (all in the checkout):
  formal/timing/policy.json               open_roots (bytecode roots not certified)
                                          unchecked_owned_callees (aggregate unchecked labels)
  formal/timing/PRODUCTION-EVIDENCE.json  roots[*].call_targets of the five original caller certificates,
                                          from which the opaque owned callee set is recomputed and compared
                                          with the recorded assumed_owned_callees
  formal/source/callee-map/callee-map.json  traced Dafny roots, leaf callees and registered modules
  formal/source/callee-map/residual-plan.json  reviewed label -> Dafny root mapping and plan

For every label the source-trace status is derived, not declared:
  source-traced  every named Dafny root is a traced root (or a leaf callee) of the joint map
  partial        some, not all
  none           no named Dafny root is traced, or the label is handwritten Java / runtime plumbing

With --classes/--javap, the owned handwritten adapter classes are disassembled with the trusted
formal/timing/bytecode_trace.py parser and every method is listed with its exception-handler and athrow
counts and its bytecode trace status. Without them, the committed adapter section is kept but its source
hashes are still rechecked.

--check fails if the committed residual-inventory.json differs from the recomputation; --write updates it.
The bytecode residual sets themselves are not changed by this script: they belong to formal/timing.
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OUT = HERE / 'residual-inventory.json'


def load(rel):
    return json.loads((ROOT / rel).read_text())


def sha(rel):
    return hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()


def open_root_label(o):
    return o['class'] + '.' + o['method'].split(':', 1)[0]


def recompute_assumed(policy, evidence):
    names = {r['class'] + '.' + r['name'] + ':' + r['descriptor'] for r in policy['roots']}
    roots = [r for r in evidence['roots'] if r['class'] + '.' + r['method'] in names]
    if len(roots) != len(names):
        raise SystemExit(f'PRODUCTION-EVIDENCE has {len(roots)} of the {len(names)} policy caller roots')
    targets = sorted({t for r in roots for t in r['call_targets'] if t.startswith('io/github/mahmoudimus/')})
    recorded = sorted(x['target'] for x in evidence['assumed_owned_callees'])
    if targets != recorded:
        raise SystemExit('recomputed opaque owned callees differ from assumed_owned_callees: '
                         + json.dumps(sorted(set(targets) ^ set(recorded))))
    return targets


def dafny_status(ref, traced, leaves, modules, untraced_execs):
    if ref.endswith('.*'):
        prefix = ref[:-1]
        module = ref.split('.', 1)[0]
        if module not in modules:
            return 'none'
        hit = any(r.startswith(prefix) for r in traced)
        miss = any(u.startswith(prefix) for u in untraced_execs)
        return 'traced' if hit and not miss else 'partial' if hit else 'none'
    if ref in traced:
        return 'traced'
    if ref in leaves:
        return 'leaf'
    return 'none'


def classify(refs, traced, leaves, modules, untraced_execs):
    st = [dafny_status(r, traced, leaves, modules, untraced_execs) for r in refs]
    good = [s in ('traced', 'leaf') for s in st]
    status = 'none' if not refs or not any(good) and 'partial' not in st else \
        'source-traced' if all(good) else 'partial'
    return status, dict(zip(refs, st))


def adapters_from_classes(plan, policy, assumed, classes, javap):
    sys.path.insert(0, str(ROOT / 'formal/timing'))
    import bytecode_trace as bt
    certified = {f"{r['class']}.{r['name']}:{r['descriptor']}"
                 for key in ('roots', 'helper_roots', 'callee_roots', 'composed_roots') for r in policy.get(key, [])}
    open_ = {o['class'] + '.' + o['method'] for o in policy['open_roots']}
    assumed_dot = {a.split(':', 1)[0].replace('/', '.') + ':' + a.split(':', 1)[1] for a in assumed}
    rows = []
    for cls in sorted(plan['adapters']['classes']):
        for key, m in sorted(bt.disassemble(Path(javap), Path(classes), cls).items()):
            name, desc = key.split(':', 1)
            full = cls + '.' + ('<init>' if name == cls else name) + ':' + desc
            status = ('bytecode-certified' if full in certified else 'bytecode-open-root' if full in open_
                      else 'assumed-by-callers' if full in assumed_dot else 'no-trace-obligation')
            rows.append({'method': full, 'handlers': len(m.handlers), 'exception_table': m.exception_table,
                         'athrow': sum(1 for i in m.insns if getattr(i, 'op', None) == 'athrow'),
                         'status': status})
    return rows


def build(args, previous):
    policy = load('formal/timing/policy.json')
    evidence = load('formal/timing/PRODUCTION-EVIDENCE.json')
    cmap = load('formal/source/callee-map/callee-map.json')
    plan = load('formal/source/callee-map/residual-plan.json')

    open_roots = [open_root_label(o) for o in policy['open_roots']]
    unchecked = list(policy['unchecked_owned_callees'])
    assumed = recompute_assumed(policy, evidence)
    if not set(assumed) <= set(unchecked):
        raise SystemExit('assumed owned callees are not all in unchecked_owned_callees')
    labels = {}
    for name, members in (('open_roots', open_roots), ('assumed_owned_callees', assumed),
                          ('unchecked_owned_callees', unchecked)):
        if len(set(members)) != len(members):
            raise SystemExit(f'duplicate labels in {name}')
        for m in members:
            labels.setdefault(m, []).append(name)
    missing = sorted(set(labels) - set(plan['labels']))
    extra = sorted(set(plan['labels']) - set(labels))
    if missing or extra:
        raise SystemExit('residual-plan.json does not cover the inventory exactly: missing '
                         + json.dumps(missing) + ' extra ' + json.dumps(extra))

    traced = {e['root'] for e in cmap['ids'] if e['kind'] != 'leaf'} | {u['root'] for u in cmap['uncalled_roots']}
    leaves = set(cmap['leaf_callees'])
    modules = {c['module'] for c in cmap['components'] if not c.get('root_filter')}
    untraced_execs = {n for v in cmap['untraced_executables'].values() for n in v}
    ids = {e['root']: e['id'] for e in cmap['ids']}

    rows = []
    for label in sorted(labels):
        p = plan['labels'][label]
        status, per_ref = classify(p['dafny'], traced, leaves, modules, untraced_execs)
        rows.append({'label': label, 'sets': labels[label], 'category': p['category'], 'source_trace': status,
                     'dafny': per_ref, 'callee_map_ids': {r: ids[r] for r in p['dafny'] if r in ids},
                     'plan': p['plan']})

    def counts(setname):
        members = [r for r in rows if setname in r['sets']]
        out = {'total': len(members)}
        for s in ('source-traced', 'partial', 'none'):
            out[s] = sum(1 for r in members if r['source_trace'] == s)
        return out

    adapter_sources = {cls: {'path': path, 'sha256': sha(path)} for cls, path in sorted(plan['adapters']['classes'].items())}
    if args.classes:
        methods = adapters_from_classes(plan, policy, assumed, args.classes, args.javap)
    else:
        methods = (previous or {}).get('adapters', {}).get('methods')
        if methods is None:
            raise SystemExit('no committed adapter methods: pass --classes and --javap once')
    lacking = [m['method'] for m in methods if m['status'] == 'no-trace-obligation']
    exception_paths = [m['method'] for m in methods if m['handlers'] or m['exception_table'] or m['athrow']]
    return {
        'schema': 'microproxy.residual-inventory/1',
        'qualification': False,
        'inputs': {rel: sha(rel) for rel in ('formal/timing/policy.json', 'formal/timing/PRODUCTION-EVIDENCE.json',
                                              'formal/source/callee-map/callee-map.json',
                                              'formal/source/callee-map/residual-plan.json')},
        'bytecode_inventory': {'open_roots': len(open_roots), 'assumed_owned_callees': len(assumed),
                               'unchecked_owned_callees': len(unchecked), 'distinct_labels': len(rows),
                               'note': 'formal/timing sets, unchanged; the 19 are recomputed from the five caller certificates'},
        'source_trace_cross_reference': {s: counts(s) for s in ('open_roots', 'assumed_owned_callees', 'unchecked_owned_callees')},
        'labels': rows,
        'adapters': {'sources': adapter_sources, 'methods': methods,
                     'methods_without_trace_obligation': len(lacking),
                     'methods_with_exception_paths': len(exception_paths),
                     'exception_paths': exception_paths,
                     'plan': plan['adapters']['plan']},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--check', action='store_true')
    mode.add_argument('--write', action='store_true')
    parser.add_argument('--classes', help='compiled quic classes (quic/target/classes)')
    parser.add_argument('--javap', help='javap binary used with --classes')
    args = parser.parse_args()
    if bool(args.classes) != bool(args.javap):
        parser.error('--classes and --javap go together')
    previous = json.loads(OUT.read_text()) if OUT.exists() else None
    fresh = build(args, previous)
    text = json.dumps(fresh, indent=1, sort_keys=True) + '\n'
    if args.write:
        OUT.write_text(text)
    elif not OUT.exists() or OUT.read_text() != text:
        raise SystemExit('residual-inventory.json is stale; rerun with --write and review the diff')
    x = fresh['source_trace_cross_reference']
    print('RESIDUAL-INVENTORY OK: ' + ' '.join(
        f"{k}={v['total']}(traced={v['source-traced']},partial={v['partial']},none={v['none']})" for k, v in x.items())
        + f" adapters_without_trace_obligation={fresh['adapters']['methods_without_trace_obligation']}"
        + f" adapter_exception_paths={fresh['adapters']['methods_with_exception_paths']} qualification=false")


if __name__ == '__main__':
    main()
