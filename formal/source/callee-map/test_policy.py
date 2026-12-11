"""Unit tests for the joint callee-map policy over synthetic extractor documents (no Dafny needed)."""

import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import policy  # noqa: E402

REGISTRY = {
    'partition': {'A': 1000, 'B': 1100, 'C': 1200},
    'units': [{'entry': 'u.dfy', 'markers': ['ST._default.Call'], 'events': ['ST._default.'], 'call_tag': 1,
               'call_constructors': ['O.Event.Call']}],
    'components': [
        {'component': 'A', 'module': 'ModA', 'unit': 'u.dfy'},
        {'component': 'B', 'module': 'ModB', 'unit': 'u.dfy'},
        {'component': 'C', 'module': 'ModC', 'unit': 'u.dfy', 'legacy_local_scopes': ['A']},
    ],
}


def root(name, arity=1, kind='traced-method', tf=None):
    return {'name': name, 'module': name.split('.')[0], 'kind': kind, 'arity': arity,
            'trace_function': tf or name + 'Trace', 'trace_binding': 'ensures'}


def occ(module, enclosing, target, kind, callees=None, arity=1, detail=None, site=1):
    o = {'module': module, 'enclosing': enclosing, 'part': 'body', 'marker': 'ST._default.Call',
         'location': f'{enclosing}:{site}', 'site': site, 'target': target, 'arity': arity, 'binding_kind': kind}
    if callees is not None:
        o['binding_callees'] = callees
    if detail is not None:
        o['binding_detail'] = detail
    return o


def doc():
    return {'modules': ['ModA', 'ModB', 'ModC'],
            'roots': [root('ModA._default.Leaf'), root('ModA._default.Mid'), root('ModB._default.Top'),
                      root('ModC._default.User', arity=2)],
            'untraced_executables': [{'module': 'ModB', 'name': 'ModB._default.Plain', 'kind': 'method'}],
            'occurrences': [
                occ('ModA', 'ModA._default.Mid', 1, 'call-output', ['ModA._default.Leaf']),
                occ('ModA', 'ModA._default.MidTrace', 1, 'trace-function', ['ModA._default.Leaf']),
                occ('ModB', 'ModB._default.Top', 1002, 'call-output', ['ModA._default.Mid']),
                occ('ModC', 'ModC._default.User', 2, 'call-output', ['ModA._default.Mid'], site=1),
                occ('ModC', 'ModC._default.UserTrace', 2, 'summary', detail='ModC._default.MidCopy', site=2),
                occ('ModC', 'ModC._default.MidCopy', 1, 'inline', detail='Ops', site=3),
                occ('ModB', 'ModB._default.TopTrace', 1002, 'inline', detail='Ops', site=4),
            ],
            'raw_calls': []}


def codes(reg, d):
    try:
        policy.build_map(reg, [d])
    except policy.MapError as exc:
        return sorted({c for c, _ in exc.errors})
    return []


class PolicyTest(unittest.TestCase):
    def test_positive(self):
        m = policy.build_map(REGISTRY, [doc()])
        self.assertEqual([(e['id'], e['root']) for e in m['ids']],
                         [(1001, 'ModA._default.Leaf'), (1002, 'ModA._default.Mid')])
        self.assertEqual(m['summaries'], {'ModC._default.MidCopy': 'ModA._default.Mid'})
        self.assertEqual(m['legacy_local_scopes'], [{'caller': 'C', 'callee': 'A', 'labels': [2]}])
        self.assertEqual([u['root'] for u in m['uncalled_roots']], ['ModB._default.Top', 'ModC._default.User'])
        self.assertFalse(m['qualification'])
        self.assertEqual(policy.canonical(m), policy.canonical(policy.build_map(REGISTRY, [doc()])))

    def test_partition(self):
        reg = copy.deepcopy(REGISTRY)
        reg['partition']['B'] = 1000
        self.assertEqual(codes(reg, doc()), ['JCM001'])
        reg = copy.deepcopy(REGISTRY)
        reg['partition']['B'] = 1150
        self.assertEqual(codes(reg, doc()), ['JCM001'])
        reg = copy.deepcopy(REGISTRY)
        reg['components'].append({'component': 'A', 'module': 'ModA', 'unit': 'u.dfy'})
        self.assertIn('JCM001', codes(reg, doc()))
        d = doc()
        d['modules'] = ['ModA', 'ModB']
        self.assertEqual(codes(REGISTRY, d), ['JCM001'])

    def test_non_literal(self):
        d = doc()
        d['occurrences'][0]['target'] = None
        self.assertEqual(codes(REGISTRY, d), ['JCM002'])

    def test_namespaces(self):
        d = doc()
        d['occurrences'][2]['target'] = 1102
        self.assertIn('JCM003', codes(REGISTRY, d))
        d = doc()
        d['occurrences'][2]['target'] = 1902
        self.assertEqual(codes(REGISTRY, d), ['JCM003'])
        d = doc()
        d['occurrences'][2]['target'] = 2
        self.assertIn('JCM004', codes(REGISTRY, d))
        reg = copy.deepcopy(REGISTRY)
        del reg['components'][2]['legacy_local_scopes']
        self.assertIn('JCM004', codes(reg, doc()))

    def test_collisions(self):
        d = doc()
        d['occurrences'][1]['binding_callees'] = ['ModA._default.Mid']
        self.assertIn('JCM005', codes(REGISTRY, d))
        d = doc()
        d['occurrences'][2]['target'] = 1003
        self.assertIn('JCM006', codes(REGISTRY, d))

    def test_unresolved(self):
        d = doc()
        d['occurrences'][5]['target'] = 9
        self.assertEqual(codes(REGISTRY, d), ['JCM007'])
        d = doc()
        d['occurrences'][6]['target'] = 1005
        self.assertEqual(codes(REGISTRY, d), ['JCM007'])

    def test_callee_shape(self):
        d = doc()
        d['occurrences'][0]['binding_callees'] = ['ModA._default.Leaf', 'ModA._default.Mid']
        self.assertIn('JCM008', codes(REGISTRY, d))
        d = doc()
        d['occurrences'][0]['binding_callees'] = ['ModZ._default.X']
        self.assertIn('JCM008', codes(REGISTRY, d))
        d = doc()
        d['occurrences'][0]['binding_callees'] = ['ModB._default.Plain']
        self.assertIn('JCM008', codes(REGISTRY, d))
        d = doc()
        d['occurrences'][0]['binding_kind'] = 'local-other'
        self.assertIn('JCM008', codes(REGISTRY, d))

    def test_arity(self):
        d = doc()
        d['occurrences'][0]['arity'] = 3
        self.assertEqual(codes(REGISTRY, d), ['JCM009'])
        d = doc()
        d['occurrences'][6]['arity'] = 3
        self.assertEqual(codes(REGISTRY, d), ['JCM009'])

    def test_summary(self):
        d = doc()
        d['occurrences'].append(occ('ModC', 'ModC._default.UserTrace', 1001, 'summary', detail='ModC._default.MidCopy', site=9))
        self.assertIn('JCM010', codes(REGISTRY, d))

    def test_range(self):
        d = doc()
        d['occurrences'][0]['target'] = 100
        self.assertEqual(codes(REGISTRY, d), ['JCM013'])
        d = doc()
        d['occurrences'][2]['target'] = 1000
        self.assertEqual(codes(REGISTRY, d), ['JCM013'])

    def test_summary_inner_label_resolves_after_its_summary(self):
        # Inner label listed before the summary occurrence: it must still resolve in A's scope.
        d = doc()
        inner = d['occurrences'].pop(5)
        d['occurrences'].insert(0, inner)
        m = policy.build_map(REGISTRY, [d])
        self.assertIn('ModC._default.MidCopy', next(e for e in m['ids'] if e['id'] == 1001)['callers'])

    def test_summary_inner_label_clash_with_own_scope(self):
        # C gets its own label 1 (ModC.Own); the inner label 1 of MidCopy must not silently bind to it,
        # whichever order the occurrences come in.
        for inner_first in (True, False):
            d = doc()
            d['roots'].append(root('ModC._default.Own'))
            d['occurrences'].append(occ('ModC', 'ModC._default.User', 1, 'call-output', ['ModC._default.Own'], site=7))
            if inner_first:
                d['occurrences'].insert(0, d['occurrences'].pop(5))
            self.assertEqual(codes(REGISTRY, d), ['JCM015'], inner_first)

    def test_summary_inner_label_never_falls_back_to_own_scope(self):
        d = doc()
        d['roots'].append(root('ModC._default.Own'))
        d['occurrences'].append(occ('ModC', 'ModC._default.User', 9, 'call-output', ['ModC._default.Own'], site=7))
        d['occurrences'][5]['target'] = 9
        self.assertEqual(codes(REGISTRY, d), ['JCM015'])

    def test_raw_calls(self):
        for kind, detail in (('constructor', 'O.Event.Call'), ('literal', '[1, ..] of length 4')):
            d = doc()
            d['raw_calls'] = [{'module': 'ModA', 'enclosing': 'ModA._default.MidTrace', 'kind': kind,
                               'detail': detail, 'location': 'a.dfy:1:1'}]
            self.assertEqual(codes(REGISTRY, d), ['JCM014'])
        d = doc()
        del d['raw_calls']
        self.assertEqual(codes(REGISTRY, d), ['JCM014'])
        reg = copy.deepcopy(REGISTRY)
        del reg['units'][0]['call_tag']
        self.assertEqual(codes(reg, doc()), ['JCM001'])

    def test_frozen(self):
        m = policy.build_map(REGISTRY, [doc()])
        text = policy.canonical(m)
        self.assertEqual(policy.compare_frozen(m, text, policy.sha256_text(text)), [])
        self.assertEqual([c for c, _ in policy.compare_frozen(m, text, '0' * 64)], ['JCM012'])
        stale = json.loads(text)
        stale['ids'] = stale['ids'][1:]
        stale_text = policy.canonical(stale)
        self.assertEqual([c for c, _ in policy.compare_frozen(m, stale_text, policy.sha256_text(stale_text))], ['JCM011'])


if __name__ == '__main__':
    unittest.main()
