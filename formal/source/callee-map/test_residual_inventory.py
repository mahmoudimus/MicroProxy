"""Unit tests for residual_inventory.py over a synthetic checkout (no javap needed)."""

import json
import re
import sys
import tempfile
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import residual_inventory as ri  # noqa: E402

ADAPTER = 'pkg.Adapter'
ADAPTER_SRC = 'src/pkg/Adapter.java'
CALLER = 'pkg.Gen.__default'
FACTS = [
    {'method': ADAPTER + '.bridge:(I)I', 'handlers': 1, 'exception_table': True, 'athrow': 0},
    {'method': ADAPTER + '.helper:()V', 'handlers': 0, 'exception_table': False, 'athrow': 1},
]


def write(root, rel, obj):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(obj if isinstance(obj, str) else json.dumps(obj, indent=1))


def checkout(root, open_roots=(), leaf_label=False):
    write(root, 'formal/timing/policy.json', {
        'roots': [{'class': CALLER, 'name': 'Caller', 'descriptor': '()V'}],
        'open_roots': [{'class': c, 'method': m, 'status': 'unsupported'} for c, m in open_roots],
        'unchecked_owned_callees': ['io/github/mahmoudimus/X.y:()V'],
    })
    write(root, 'formal/timing/PRODUCTION-EVIDENCE.json', {
        'roots': [{'class': CALLER, 'method': 'Caller:()V', 'call_targets': ['io/github/mahmoudimus/X.y:()V']}],
        'assumed_owned_callees': [{'target': 'io/github/mahmoudimus/X.y:()V'}],
    })
    ids = []
    if leaf_label:
        ids = [{'id': 1802, 'root': 'Gen._default.Valid', 'kind': 'leaf', 'trace_binding': 'none',
                'trace_function': None},
               {'id': 1801, 'root': 'Gen._default.Traced', 'kind': 'traced-method', 'trace_binding': 'ensures',
                'trace_function': 'Gen._default.TracedTrace'}]
    write(root, 'formal/source/callee-map/callee-map.json', {
        'ids': ids, 'uncalled_roots': [], 'leaf_callees': ['Gen._default.Valid'] if leaf_label else [],
        'components': [], 'untraced_executables': {}})
    dafny = ['Gen._default.Valid'] if leaf_label else []
    labels = {'io/github/mahmoudimus/X.y:()V': {'dafny': dafny, 'category': 'handwritten-adapter', 'plan': 'p'}}
    for c, m in open_roots:
        labels[c + '.' + m.split(':', 1)[0]] = {'dafny': [], 'category': 'handwritten-adapter', 'plan': 'p'}
    write(root, 'formal/source/callee-map/residual-plan.json', {
        'labels': labels, 'adapters': {'classes': {ADAPTER: ADAPTER_SRC}, 'plan': {}}})
    write(root, ADAPTER_SRC, 'class Adapter {}\n')


class ResidualInventoryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        checkout(self.root)
        self.saved = ri.adapters_from_classes
        ri.adapters_from_classes = lambda root, plan, classes, javap: ([dict(f) for f in FACTS], {ADAPTER: [ADAPTER]})
        ri.run(self.root, write=True, classes='classes', javap='javap')

    def tearDown(self):
        ri.adapters_from_classes = self.saved
        self.tmp.cleanup()

    def inventory(self):
        return json.loads((self.root / ri.OUT_REL).read_text())

    def test_check_passes_after_write(self):
        fresh = ri.run(self.root, write=False)
        self.assertEqual(fresh['adapters']['methods_without_trace_obligation'], 2)
        self.assertEqual(fresh['adapters']['methods_with_exception_paths'], 2)

    def test_policy_change_recomputes_status_without_classes(self):
        checkout(self.root, open_roots=[(ADAPTER, 'bridge:(I)I')])
        with self.assertRaises(ri.Stale):
            ri.run(self.root, write=False)
        fresh = ri.run(self.root, write=True)
        status = {m['method']: m['status'] for m in fresh['adapters']['methods']}
        self.assertEqual(status[ADAPTER + '.bridge:(I)I'], 'bytecode-open-root')
        self.assertEqual(fresh['adapters']['methods_without_trace_obligation'], 1)
        ri.run(self.root, write=False)

    def test_adapter_source_change_refuses_write_and_check_without_classes(self):
        before = (self.root / ri.OUT_REL).read_text()
        write(self.root, ADAPTER_SRC, 'class Adapter { void more() {} }\n')
        with self.assertRaises(ri.Stale):
            ri.run(self.root, write=True)
        with self.assertRaises(ri.Stale):
            ri.run(self.root, write=False)
        self.assertEqual((self.root / ri.OUT_REL).read_text(), before)
        ri.run(self.root, write=True, classes='classes', javap='javap')
        ri.run(self.root, write=False)

    def test_tampered_status_is_detected(self):
        inv = self.inventory()
        inv['adapters']['methods'][0]['status'] = 'bytecode-certified'
        (self.root / ri.OUT_REL).write_text(ri.render(inv))
        with self.assertRaises(ri.Stale):
            ri.run(self.root, write=False)

    def test_inventory_without_compiled_class_list_is_stale(self):
        # An inventory taken before nested classes were enumerated has no compiled class list; its facts may
        # omit nested classes, so --check must not reuse them.
        inv = self.inventory()
        for entry in inv['adapters']['bytecode_sources'].values():
            del entry['compiled_classes']
        (self.root / ri.OUT_REL).write_text(ri.render(inv))
        with self.assertRaises(ri.Stale):
            ri.run(self.root, write=False)

    def test_leaf_label_is_not_source_traced(self):
        checkout(self.root, leaf_label=True)
        fresh = ri.run(self.root, write=True)
        row = fresh['labels'][0]
        self.assertEqual(row['source_trace'], 'leaf-without-trace')
        self.assertEqual(row['trace_binding'], {'Gen._default.Valid': 'none'})
        counts = fresh['source_trace_cross_reference']['assumed_owned_callees']
        self.assertEqual((counts['source-traced'], counts['leaf-without-trace']), (0, 1))
        self.assertEqual(fresh['callee_map_trace_bindings']['leaf_ids'], [1802])


class FakeMethod:
    def __init__(self, handlers=0, athrow=0):
        self.handlers = [object()] * handlers
        self.exception_table = bool(handlers)
        self.insns = [types.SimpleNamespace(op='athrow')] * athrow


class NestedClassTest(unittest.TestCase):
    """adapters_from_classes must disassemble Outer$Nested classes compiled from an adapter source."""

    def test_nested_classes_are_disassembled(self):
        with tempfile.TemporaryDirectory() as tmp:
            classes = Path(tmp)
            (classes / 'pkg').mkdir()
            for name in ('Adapter', 'Adapter$Key', 'Adapter$1', 'AdapterOther'):
                (classes / 'pkg' / (name + '.class')).write_bytes(b'')
            seen = []

            def disassemble(javap, classpath, cls):
                seen.append(cls)
                simple = cls.rsplit('.', 1)[1]
                return {cls + ':()V': FakeMethod(), 'run:([B)[B': FakeMethod(handlers=1 if '$' in simple else 0)}

            fake = types.ModuleType('bytecode_trace')
            fake.disassemble = disassemble
            saved = sys.modules.get('bytecode_trace')
            sys.modules['bytecode_trace'] = fake
            try:
                result = ri.adapters_from_classes(classes, {'adapters': {'classes': {ADAPTER: ADAPTER_SRC}}},
                                                  classes, 'javap')
            finally:
                if saved is None:
                    del sys.modules['bytecode_trace']
                else:
                    sys.modules['bytecode_trace'] = saved
            facts = result[0] if isinstance(result, tuple) else result
            self.assertEqual(seen, ['pkg.Adapter', 'pkg.Adapter$1', 'pkg.Adapter$Key'])
            methods = {f['method'] for f in facts}
            self.assertIn('pkg.Adapter$Key.run:([B)[B', methods)
            self.assertIn('pkg.Adapter$Key.<init>:()V', methods)
            self.assertEqual(sum(1 for f in facts if f['handlers']), 2)
            self.assertEqual(result[1], {ADAPTER: ['pkg.Adapter', 'pkg.Adapter$1', 'pkg.Adapter$Key']})


def section(text, heading):
    start = text.index(heading)
    end = text.find('\n### ', start + len(heading))
    return ' '.join(text[start:end if end != -1 else None].split())


class CommittedDocsTest(unittest.TestCase):
    """The V7 disposition figures in the docs are the committed inventory's and map's, not hand-copied."""

    @classmethod
    def setUpClass(cls):
        cls.inv = json.loads((ri.ROOT / ri.OUT_REL).read_text())
        cls.cmap = json.loads((ri.ROOT / 'formal/source/callee-map/callee-map.json').read_text())
        cls.docs = section((ri.ROOT / 'docs/formal-security.md').read_text(),
                           '### V7 composition status and dispositions')
        cls.readme = ' '.join((ri.ROOT / 'formal/source/callee-map/README.md').read_text().split())
        cls.ledger = json.loads((ri.ROOT / 'formal/crypto-obligations.json').read_text())

    def test_adapter_figures(self):
        a = self.inv['adapters']
        expected = (len(a['bytecode_sources']), a['compiled_classes'], len(a['methods']),
                    a['methods_without_trace_obligation'], a['methods_with_exception_paths'])
        for name, text in (('docs', self.docs), ('README', self.readme)):
            m = re.search(r'The (\w+) owned adapter (?:classes|sources) compile to (\d+) classes with (\d+) methods\. '
                          r'Of these, (\d+) have no trace obligation and (\d+) have exception paths', text)
            self.assertIsNotNone(m, name)
            words = {'eight': 8}
            self.assertEqual((words[m[1]],) + tuple(int(x) for x in m.groups()[1:]), expected, name)

    def test_mlkem_facade_exception_paths(self):
        n = sum(1 for p in self.inv['adapters']['exception_paths'] if p.startswith('io.github.mahmoudimus.quic.tls.MlKem768'))
        m = re.search(r'`tls\.MlKem768` \(handwritten facade with its nested `DecapsulationKey` and `Encapsulation` '
                      r'classes, (\w+) methods with exception paths', self.docs)
        self.assertIsNotNone(m)
        self.assertEqual({'three': 3, 'six': 6}[m[1]], n)

    def test_trace_binding_figures(self):
        b = self.inv['callee_map_trace_bindings']['by_binding']
        m = re.search(r'Of the (\d+) ids, (\d+) have an `ensures` trace equation, (\d+) are bound only by the '
                      r'`<Name>Trace` sibling convention, (\d+) inline their observations in the caller trace and '
                      r'(\d+) is a leaf with no trace function', self.docs)
        self.assertIsNotNone(m)
        self.assertEqual(tuple(int(x) for x in m.groups()),
                         (len(self.cmap['ids']), b['ensures'], b['convention'], b['inline'], b['none']))

    def test_cross_reference_table(self):
        names = {'Open roots': 'open_roots', 'Assumed owned callees': 'assumed_owned_callees',
                 'Unchecked labels': 'unchecked_owned_callees'}
        found = 0
        for row, key in names.items():
            m = re.search(r'\| ' + row + r' \| (\d+) \| (\d+) \| (\d+) \| (\d+) \| (\d+) \|', self.docs)
            self.assertIsNotNone(m, row)
            c = self.inv['source_trace_cross_reference'][key]
            self.assertEqual(tuple(int(x) for x in m.groups()),
                             (c['total'], c['source-traced'], c['source-traced-by-convention-only'],
                              c['leaf-without-trace'], c['none']), row)
            found += 1
        self.assertEqual(found, 3)

    def test_equality_provider_assumption_is_in_the_ledger(self):
        # The Java-comparison disposition rests on MessageDigest.isEqual; that must be a recorded V7 assumption.
        self.assertIn('MessageDigest.isEqual', self.docs)
        named = [k for k, v in self.ledger['assumptions'].items() if 'MessageDigest.isEqual' in v['statement']]
        self.assertEqual(named, ['jdk-primitives'])
        v7 = next(o for o in self.ledger['obligations'] if o['id'] == 'V7')
        self.assertIn('jdk-primitives', v7['assumptions'])
        self.assertIn('ledger assumption `jdk-primitives`', self.docs)


if __name__ == '__main__':
    unittest.main()
