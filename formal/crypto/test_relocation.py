"""Fail-closed checks for relocation.py: the contract, the pom, the class-file scan and the exact
comparison against a second run of the pinned relocation."""
import json
import os
from pathlib import Path
import re
import shutil
import struct
import tempfile
import unittest
import warnings
from zipfile import ZipFile

import delivery
import relocation

MANIFEST = json.loads((delivery.HERE / 'delivery.json').read_text())
JDK = Path(os.environ.get('MICROPROXY_JAVA_HOME', '/nonexistent'))
RUNTIME = Path(os.environ.get('CRYPTO_RUNTIME', Path.home() / '.m2/repository/org/dafny/DafnyRuntime/4.9.1/DafnyRuntime-4.9.1.jar'))
REPOSITORY = Path(os.environ.get('MICROPROXY_MAVEN_REPOSITORY', Path.home() / '.m2/repository'))
CLASSES = delivery.ROOT / 'quic/target/classes'


def class_file(*strings, tag=None):
    """A minimal class-file prefix whose constant pool holds the given UTF-8 strings."""
    pool = b''.join(b'\x01' + struct.pack('>H', len(s.encode())) + s.encode() for s in strings)
    if tag is not None:
        pool += bytes([tag])
    return b'\xca\xfe\xba\xbe\x00\x00\x00\x41' + struct.pack('>H', len(strings) + 1 + (tag is not None)) + pool


class ContractTests(unittest.TestCase):
    def test_pinned_contract_is_valid(self):
        pinned = relocation.contract(MANIFEST)
        self.assertEqual(pinned['target'], 'io.github.mahmoudimus.quic.internal.dafny')
        self.assertEqual(pinned['artifact'], 'org.dafny:DafnyRuntime')

    def test_malformed_contracts_fail(self):
        def changed(**values):
            manifest = json.loads(json.dumps(MANIFEST))
            manifest['relocation'].update(values)
            return manifest
        rules = MANIFEST['relocation']['rules']
        cases = {
            'missing': {k: v for k, v in MANIFEST.items() if k != 'relocation'},
            'execution': changed(execution='other'),
            'artifact': changed(artifact='org.dafny:Other'),
            'outside target': changed(rules=rules + [{'pattern': 'x', 'shaded': 'elsewhere.x'}]),
            'duplicate pattern': changed(rules=rules + [dict(rules[0])]),
            'extra key': changed(rules=[dict(rules[0], minimize=True)]),
            'empty': changed(rules=[]),
            'not a package': changed(rules=[{'pattern': 'dafny/', 'shaded': rules[0]['shaded']}]),
        }
        for name, manifest in cases.items():
            with self.subTest(name=name), self.assertRaises(RuntimeError):
                relocation.contract(manifest)

    def test_relocated_name_uses_package_prefixes(self):
        rules = MANIFEST['relocation']['rules']
        self.assertEqual(relocation.relocated_name('dafny/Helpers.class', rules),
                         'io/github/mahmoudimus/quic/internal/dafny/Helpers.class')
        self.assertEqual(relocation.relocated_name('_System/nat.class', rules),
                         'io/github/mahmoudimus/quic/internal/dafny/_System/nat.class')
        self.assertIsNone(relocation.relocated_name('dafnyx/Helpers.class', rules))
        self.assertIsNone(relocation.relocated_name('META-INF/MANIFEST.MF', rules))


class PomTests(unittest.TestCase):
    def setUp(self):
        self.workspace = tempfile.TemporaryDirectory(prefix='relocation-pom-')
        self.addCleanup(self.workspace.cleanup)
        self.root = Path(self.workspace.name)
        (self.root / 'quic').mkdir()
        self.pom = (delivery.ROOT / 'quic/pom.xml').read_text()
        self.parent = (delivery.ROOT / 'pom.xml').read_text()

    def check(self, pom=None, parent=None):
        (self.root / 'quic/pom.xml').write_text(pom if pom is not None else self.pom)
        (self.root / 'pom.xml').write_text(parent if parent is not None else self.parent)
        return relocation.check_pom(self.root, relocation.contract(MANIFEST))

    def test_repository_pom_matches_the_contract(self):
        found = self.check()
        self.assertEqual(found['includes'], ['org.dafny:DafnyRuntime'])

    def test_changed_poms_fail(self):
        shaded = '<shadedPattern>io.github.mahmoudimus.quic.internal.dafny</shadedPattern>'
        self.assertIn(shaded, self.pom)
        self.assertIn('<optional>true</optional>', self.pom)
        cases = {
            'not optional': (self.pom.replace('<optional>true</optional>', '', 1), None),
            'minimizeJar': (self.pom.replace('<createDependencyReducedPom>',
                                             '<minimizeJar>true</minimizeJar><createDependencyReducedPom>', 1), None),
            'other target': (self.pom.replace(shaded, '<shadedPattern>other.dafny</shadedPattern>', 1), None),
            'no reduced pom': (self.pom.replace('<createDependencyReducedPom>true', '<createDependencyReducedPom>false', 1), None),
            'more includes': (self.pom.replace('<include>org.dafny:DafnyRuntime</include>',
                                               '<include>org.dafny:DafnyRuntime</include><include>*:*</include>', 1), None),
            'shade version': (None, re.sub(r'(<artifactId>maven-shade-plugin</artifactId>\s*<version>)3\.6\.0',
                                           r'\g<1>3.5.0', self.parent, count=1)),
        }
        for name, (pom, parent) in cases.items():
            if parent is not None:
                self.assertNotEqual(parent, self.parent, name)
            with self.subTest(name=name), self.assertRaises(RuntimeError):
                self.check(pom, parent)


class ClassScanTests(unittest.TestCase):
    PACKAGES = ['dafny', '_System']

    def test_internal_descriptor_and_dotted_references_are_found(self):
        for reference in ('dafny/Helpers', 'Ldafny/TypeDescriptor;', '(Ldafny/DafnySequence;)V',
                          '[L_System/nat;', 'dafny.Helpers', '_System.nat'):
            with self.subTest(reference=reference):
                self.assertEqual(relocation.runtime_references(class_file('Fixture', reference), self.PACKAGES),
                                 [reference])

    def test_relocated_and_unrelated_names_are_not_references(self):
        for name in ('io/github/mahmoudimus/quic/internal/dafny/Helpers', 'Lio/github/mahmoudimus/quic/internal/dafny/_System/nat;',
                     'mydafny/X', 'dafnyx/Y', 'the dafny runtime', 'io.github.mahmoudimus.quic.internal.dafny.Helpers'):
            with self.subTest(name=name):
                self.assertEqual(relocation.runtime_references(class_file('Fixture', name), self.PACKAGES), [])

    def test_malformed_class_files_fail(self):
        for data in (b'not a class', class_file('x', tag=99), class_file('x')[:-1]):
            with self.subTest(data=data[:12]), self.assertRaises(RuntimeError):
                relocation.utf8_constants(data)

    def test_unsafe_duplicate_and_multi_release_entries_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'x.jar'
            for names in (['a/X.class', 'a/X.class'], ['../X.class'], ['META-INF/versions/21/a/X.class']):
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore', UserWarning)
                    with ZipFile(path, 'w') as jar:
                        for name in names:
                            jar.writestr(name, b'x')
                with self.subTest(names=names), self.assertRaises(RuntimeError):
                    relocation.entries(path)


def flip(source, target, name, at=-1):
    """Copy a JAR, changing one byte of one entry, keeping every other entry and the order."""
    with ZipFile(source) as jar, ZipFile(target, 'w') as out:
        found = False
        for item in jar.infolist():
            data = jar.read(item)
            if item.filename == name:
                data = bytearray(data)
                data[at] ^= 1
                data = bytes(data)
                found = True
            out.writestr(item, data)
    if not found:
        raise AssertionError('No such entry: ' + name)


BUILT = ((JDK / 'bin/java').exists() and RUNTIME.is_file() and REPOSITORY.is_dir()
         and shutil.which('mvn') is not None and CLASSES.is_dir() and delivery.maven_jar(delivery.ROOT).is_file())


# CI sets MICROPROXY_RELOCATION_REQUIRED after packaging quic, so missing inputs fail there instead of skipping.
@unittest.skipUnless(BUILT or os.environ.get('MICROPROXY_RELOCATION_REQUIRED') == '1',
                     'built quic JARs, JDK, Maven repository and pinned runtime unavailable')
class BuiltJarTests(unittest.TestCase):
    """The real build passes; one changed byte anywhere in the shipped JAR fails."""

    @classmethod
    def setUpClass(cls):
        if not BUILT:
            raise RuntimeError('MICROPROXY_RELOCATION_REQUIRED is set but the built quic JARs, JDK, '
                               'Maven repository or pinned runtime are missing')
        cls.jar = delivery.maven_jar(delivery.ROOT)
        cls.original = cls.jar.with_name('original-' + cls.jar.name)
        cls.workspace = tempfile.TemporaryDirectory(prefix='relocation-built-')
        cls.base = Path(cls.workspace.name)

    @classmethod
    def tearDownClass(cls):
        cls.workspace.cleanup()

    def run_check(self, label, jar=None, runtime=RUNTIME):
        return relocation.check(CLASSES, self.original, jar or self.jar, runtime, JDK, self.base / label,
                                plugins=REPOSITORY)

    def test_built_jar_passes_and_one_byte_anywhere_fails(self):
        receipt = json.loads(self.run_check('built').read_text())
        self.assertEqual(receipt['status'], 'complete')
        self.assertEqual(receipt['counts']['relocated_runtime_classes'], 91)
        self.assertTrue(receipt['rewritten_library_classes'])
        with ZipFile(self.jar) as jar:
            names = jar.namelist()
        self.assertFalse([n for n in names if n.startswith(('dafny/', '_System/'))])
        unchanged = next(n for n in sorted(names) if n.endswith('.class') and n.startswith('io/github/mahmoudimus/quic/')
                         and n not in receipt['rewritten_library_classes'] and n not in receipt['relocated_runtime'])
        cases = {
            'relocated runtime class': ('io/github/mahmoudimus/quic/internal/dafny/DafnySequence.class',
                                        'differ from the pinned relocation'),
            'rewritten library class': (sorted(receipt['rewritten_library_classes'])[0], 'differ from the pinned relocation'),
            'unchanged library class': (unchanged, 'without runtime references changed'),
            'bundled license': ('META-INF/LICENSE-dafny.txt', 'differ from the pinned relocation'),
            'manifest': ('META-INF/MANIFEST.MF', 'manifest differs'),
        }
        for label, (name, pattern) in cases.items():
            changed = self.base / (label.replace(' ', '-') + '.jar')
            flip(self.jar, changed, name)
            with self.subTest(label=label), self.assertRaisesRegex(RuntimeError, pattern):
                self.run_check(label.replace(' ', '-'), jar=changed)
            report = json.loads((self.base / label.replace(' ', '-') / 'receipt.json').read_text())
            self.assertEqual(report['status'], 'failed')

    def test_unpinned_runtime_fails(self):
        changed = self.base / 'runtime.jar'
        flip(RUNTIME, changed, 'dafny/DafnySequence.class')
        with self.assertRaisesRegex(RuntimeError, 'checksum mismatch'):
            self.run_check('runtime', runtime=changed)


if __name__ == '__main__':
    unittest.main()
