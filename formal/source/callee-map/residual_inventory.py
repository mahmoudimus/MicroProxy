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
counts. Those bytecode facts are recorded with the sha256 of each adapter source they were taken from.
Without --classes the committed facts are reused only while every adapter source still has that hash;
otherwise both --write and --check refuse, because the facts would be stale. Each method's status
(certified, open root, assumed by callers, or no trace obligation) is always recomputed from the current
formal/timing policy and evidence, never copied from the committed file.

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
OUT_REL = 'formal/source/callee-map/residual-inventory.json'
FACT_KEYS = ('method', 'handlers', 'exception_table', 'athrow')


class Stale(SystemExit):
    pass


def load(root, rel):
    return json.loads((root / rel).read_text())


def sha(root, rel):
    return hashlib.sha256((root / rel).read_bytes()).hexdigest()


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


def adapters_from_classes(root, plan, classes, javap):
    """Bytecode facts (no statuses) for every method of the adapter classes."""
    sys.path.insert(0, str(root / 'formal/timing'))
    import bytecode_trace as bt
    rows = []
    for cls in sorted(plan['adapters']['classes']):
        for key, m in sorted(bt.disassemble(Path(javap), Path(classes), cls).items()):
            name, desc = key.split(':', 1)
            rows.append({'method': cls + '.' + ('<init>' if name == cls else name) + ':' + desc,
                         'handlers': len(m.handlers), 'exception_table': m.exception_table,
                         'athrow': sum(1 for i in m.insns if getattr(i, 'op', None) == 'athrow')})
    return rows


def adapter_status(method, policy, assumed):
    certified = {f"{r['class']}.{r['name']}:{r['descriptor']}"
                 for key in ('roots', 'helper_roots', 'callee_roots', 'composed_roots') for r in policy.get(key, [])}
    open_ = {o['class'] + '.' + o['method'] for o in policy['open_roots']}
    assumed_dot = {a.split(':', 1)[0].replace('/', '.') + ':' + a.split(':', 1)[1] for a in assumed}
    return ('bytecode-certified' if method in certified else 'bytecode-open-root' if method in open_
            else 'assumed-by-callers' if method in assumed_dot else 'no-trace-obligation')


def build(root, previous, classes=None, javap=None):
    policy = load(root, 'formal/timing/policy.json')
    evidence = load(root, 'formal/timing/PRODUCTION-EVIDENCE.json')
    cmap = load(root, 'formal/source/callee-map/callee-map.json')
    plan = load(root, 'formal/source/callee-map/residual-plan.json')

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

    sources = {cls: {'path': path, 'sha256': sha(root, path)} for cls, path in sorted(plan['adapters']['classes'].items())}
    if classes:
        facts = adapters_from_classes(root, plan, classes, javap)
    else:
        prev = (previous or {}).get('adapters', {})
        if prev.get('bytecode_sources') != sources:
            raise Stale('adapter bytecode facts are stale or absent (adapter class list or source sha256 changed '
                        'since they were taken); rerun with --classes and --javap')
        facts = [{k: m[k] for k in FACT_KEYS} for m in prev['methods']]
    methods = [dict(f, status=adapter_status(f['method'], policy, assumed)) for f in facts]
    lacking = [m['method'] for m in methods if m['status'] == 'no-trace-obligation']
    exception_paths = [m['method'] for m in methods if m['handlers'] or m['exception_table'] or m['athrow']]
    return {
        'schema': 'microproxy.residual-inventory/1',
        'qualification': False,
        'inputs': {rel: sha(root, rel) for rel in ('formal/timing/policy.json', 'formal/timing/PRODUCTION-EVIDENCE.json',
                                                    'formal/source/callee-map/callee-map.json',
                                                    'formal/source/callee-map/residual-plan.json')},
        'bytecode_inventory': {'open_roots': len(open_roots), 'assumed_owned_callees': len(assumed),
                               'unchecked_owned_callees': len(unchecked), 'distinct_labels': len(rows),
                               'note': 'formal/timing sets, unchanged; the 19 are recomputed from the five caller certificates'},
        'source_trace_cross_reference': {s: counts(s) for s in ('open_roots', 'assumed_owned_callees', 'unchecked_owned_callees')},
        'labels': rows,
        'adapters': {'bytecode_sources': sources, 'methods': methods,
                     'methods_without_trace_obligation': len(lacking),
                     'methods_with_exception_paths': len(exception_paths),
                     'exception_paths': exception_paths,
                     'plan': plan['adapters']['plan']},
    }


def render(inventory):
    return json.dumps(inventory, indent=1, sort_keys=True) + '\n'


def run(root, write, classes=None, javap=None):
    """--write or --check against `root`; returns the fresh inventory or raises SystemExit."""
    out = root / OUT_REL
    previous = json.loads(out.read_text()) if out.exists() else None
    fresh = build(root, previous, classes, javap)
    text = render(fresh)
    if write:
        out.write_text(text)
    elif previous is None or out.read_text() != text:
        raise Stale('residual-inventory.json is stale; rerun with --write and review the diff')
    return fresh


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
    fresh = run(ROOT, args.write, args.classes, args.javap)
    x = fresh['source_trace_cross_reference']
    print('RESIDUAL-INVENTORY OK: ' + ' '.join(
        f"{k}={v['total']}(traced={v['source-traced']},partial={v['partial']},none={v['none']})" for k, v in x.items())
        + f" adapters_without_trace_obligation={fresh['adapters']['methods_without_trace_obligation']}"
        + f" adapter_exception_paths={fresh['adapters']['methods_with_exception_paths']} qualification=false")


if __name__ == '__main__':
    main()
