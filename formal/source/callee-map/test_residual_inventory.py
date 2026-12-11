"""Unit tests for residual_inventory.py over a synthetic checkout (no javap needed)."""

import json
import sys
import tempfile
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


def checkout(root, open_roots=()):
    write(root, 'formal/timing/policy.json', {
        'roots': [{'class': CALLER, 'name': 'Caller', 'descriptor': '()V'}],
        'open_roots': [{'class': c, 'method': m, 'status': 'unsupported'} for c, m in open_roots],
        'unchecked_owned_callees': ['io/github/mahmoudimus/X.y:()V'],
    })
    write(root, 'formal/timing/PRODUCTION-EVIDENCE.json', {
        'roots': [{'class': CALLER, 'method': 'Caller:()V', 'call_targets': ['io/github/mahmoudimus/X.y:()V']}],
        'assumed_owned_callees': [{'target': 'io/github/mahmoudimus/X.y:()V'}],
    })
    write(root, 'formal/source/callee-map/callee-map.json', {
        'ids': [], 'uncalled_roots': [], 'leaf_callees': [], 'components': [], 'untraced_executables': {}})
    labels = {'io/github/mahmoudimus/X.y:()V': {'dafny': [], 'category': 'handwritten-adapter', 'plan': 'p'}}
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
        ri.adapters_from_classes = lambda root, plan, classes, javap: [dict(f) for f in FACTS]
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


if __name__ == '__main__':
    unittest.main()
