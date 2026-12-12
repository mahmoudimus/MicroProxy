"""Tests for the QUIC coverage ledger validator (check_quic_coverage.py).

The fixtures in fixtures/quic-coverage/ are a valid ledger and one copy of it per rule, each
broken in exactly one place; every negative fixture must fail with that rule's message and no
other. Their references name the validator and these tests, so they do not move with the QUIC
sources. The committed ledger, quic-interop/coverage.json, is checked as well.
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_quic_coverage as coverage  # noqa: E402
import check_quic_release as release  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / 'fixtures' / 'quic-coverage'
CHECKER = 'scripts/security/check_quic_coverage.py'
TESTS = 'scripts/security/test_quic_coverage.py'


def sources() -> coverage.Sources:
    return coverage.Sources(ROOT, coverage.tracked_files(ROOT))


def fixture(name: str):
    return coverage.load(FIXTURES / name)


class CoverageFixtureTest(unittest.TestCase):
    sources: coverage.Sources

    @classmethod
    def setUpClass(cls):
        cls.sources = sources()

    def problems(self, document):
        return coverage.validate(document, self.sources)

    def assertSingleProblem(self, name, expected):
        problems = self.problems(fixture(name))
        self.assertEqual([expected], problems, name)

    def test_valid_fixture_passes(self):
        self.assertEqual([], self.problems(fixture('valid.json')))

    def test_missing_status_fails(self):
        self.assertSingleProblem('missing-status.json', "row 'fixture.rfc9000.supported': missing 'status'")

    def test_supported_without_test_fails(self):
        self.assertSingleProblem('supported-without-test.json',
                                 "row 'fixture.rfc9000.supported': a supported row needs at least one test")

    def test_unsupported_must_without_issue_fails(self):
        self.assertSingleProblem('unsupported-must-without-issue.json',
                                 "row 'fixture.rfc9000.may-absent': status unsupported at requirement_level MUST"
                                 " needs an issue that owns the gap")

    def test_dangling_file_fails(self):
        self.assertSingleProblem(
            'dangling-file.json',
            "row 'fixture.rfc9000.supported': tests reference"
            " 'scripts/security/test_quic_coverage_missing.py#test_valid_fixture_passes':"
            " scripts/security/test_quic_coverage_missing.py is not a file tracked by git")

    def test_dangling_symbol_fails(self):
        self.assertSingleProblem(
            'dangling-symbol.json',
            "row 'fixture.rfc9368.partial': implementation reference"
            " 'scripts/security/check_quic_coverage.py#followVersionNowhere': 'followVersionNowhere'"
            " is not declared in scripts/security/check_quic_coverage.py")

    def test_duplicate_id_fails(self):
        self.assertSingleProblem('duplicate-id.json', "row 'fixture.rfc9000.supported': duplicate id (also rows[3])")

    def test_unknown_enum_value_fails(self):
        self.assertSingleProblem('unknown-enum.json',
                                 "row 'fixture.rfc9369.unverified': status 'done' is not one of"
                                 " supported, partial, unsupported, unverified")

    def test_unsorted_rows_fail(self):
        self.assertSingleProblem('unsorted.json',
                                 "row 'fixture.out-of-baseline.absent': rows are not sorted by id"
                                 " ('fixture.rfc9000.may-absent' comes before it)")

    def test_every_fixture_is_exercised(self):
        named = {'valid.json', 'missing-status.json', 'supported-without-test.json',
                 'unsupported-must-without-issue.json', 'dangling-file.json', 'dangling-symbol.json',
                 'duplicate-id.json', 'unknown-enum.json', 'unsorted.json'}
        self.assertEqual(named, {path.name for path in FIXTURES.glob('*.json')})


class CoverageRuleTest(unittest.TestCase):
    """Rules beyond the fixture set, each on a copy of the valid fixture changed in one place."""

    sources: coverage.Sources

    @classmethod
    def setUpClass(cls):
        cls.sources = sources()
        cls.valid = fixture('valid.json')

    def changed(self, change):
        document = copy.deepcopy(self.valid)
        change(document)
        return coverage.validate(document, self.sources)

    def row(self, document, rid):
        return next(row for row in document['rows'] if row['id'] == rid)

    def test_wrong_schema(self):
        problems = self.changed(lambda d: d.update(schema='microproxy.quic-coverage/2'))
        self.assertEqual(["schema must be 'microproxy.quic-coverage/1', not 'microproxy.quic-coverage/2'"], problems)

    def test_not_an_object(self):
        self.assertEqual(['the ledger must be a JSON object'], coverage.validate([], self.sources))

    def test_empty_rows(self):
        self.assertEqual(['rows must be a non-empty list'], self.changed(lambda d: d.update(rows=[])))

    def test_unknown_keys(self):
        problems = self.changed(lambda d: (d.update(extra=1), self.row(d, 'fixture.rfc9000.supported')
                                           .update(owner='x')))
        self.assertEqual(["unknown top-level key 'extra'", "row 'fixture.rfc9000.supported': unknown key 'owner'"],
                         problems)

    def test_each_missing_key_is_named(self):
        for key in coverage.ROW_KEYS:
            if key == 'id':
                continue
            with self.subTest(key=key):
                problems = self.changed(lambda d: self.row(d, 'fixture.rfc9368.partial').pop(key))
                self.assertIn("row 'fixture.rfc9368.partial': missing %r" % key, problems)

    def test_missing_id_uses_the_position(self):
        problems = self.changed(lambda d: d['rows'][0].pop('id'))
        self.assertEqual(["rows[0]: missing 'id'"], problems)

    def test_undotted_or_uppercase_id(self):
        for bad in ('rfc9000', 'RFC9000.retry', 'rfc9000..retry', 'rfc9000.retry.', 'rfc 9000.retry'):
            with self.subTest(id=bad):
                problems = self.changed(lambda d: d['rows'][0].update(id=bad))
                self.assertTrue(any('is not dotted lowercase words' in p for p in problems), problems)

    def test_unknown_standard_role_and_level(self):
        for field, value in (('standard', 'RFC9114'), ('role', 'proxy'), ('requirement_level', 'MUST NOT'),
                             ('standard', None)):
            with self.subTest(field=field, value=value):
                problems = self.changed(lambda d: self.row(d, 'fixture.rfc9369.unverified').update({field: value}))
                self.assertEqual(["row 'fixture.rfc9369.unverified': %s %r is not one of %s"
                                  % (field, value, ', '.join({'standard': coverage.STANDARDS, 'role': coverage.ROLES,
                                                              'requirement_level': coverage.REQUIREMENT_LEVELS}[field]))],
                                 problems)

    def test_out_of_baseline_standard_needs_out_of_baseline_level(self):
        problems = self.changed(lambda d: self.row(d, 'fixture.out-of-baseline.absent').update(requirement_level='MAY'))
        self.assertEqual(["row 'fixture.out-of-baseline.absent': an out-of-baseline standard has requirement_level"
                          " out-of-baseline, not 'MAY'"], problems)

    def test_partial_promised_optional_without_issue(self):
        problems = self.changed(lambda d: self.row(d, 'fixture.draft.promised-gap').update(issue=None))
        self.assertEqual(["row 'fixture.draft.promised-gap': status unsupported at requirement_level"
                          " promised-optional needs an issue that owns the gap"], problems)

    def test_unverified_and_partial_must_need_issue(self):
        for status in ('partial', 'unverified', 'unsupported'):
            with self.subTest(status=status):
                problems = self.changed(lambda d: self.row(d, 'fixture.rfc9368.partial').update(status=status,
                                                                                                 issue=None))
                self.assertEqual(["row 'fixture.rfc9368.partial': status %s at requirement_level MUST needs an issue"
                                  " that owns the gap"
                                  % status], problems)

    def test_supported_must_needs_no_issue_but_bad_issue_values_fail(self):
        self.assertEqual([], self.changed(lambda d: self.row(d, 'fixture.rfc9000.supported').update(issue=12)))
        for bad in (0, -3, '116', True, 1.5):
            with self.subTest(issue=bad):
                problems = self.changed(lambda d: self.row(d, 'fixture.rfc9369.unverified').update(issue=bad))
                self.assertEqual(["row 'fixture.rfc9369.unverified': issue %r must be a positive issue number or null"
                                  % (bad,)], problems)

    def test_supported_needs_an_implementation(self):
        problems = self.changed(lambda d: self.row(d, 'fixture.rfc9000.supported').update(implementation=[]))
        self.assertEqual(["row 'fixture.rfc9000.supported': a supported row needs at least one implementation"
                          " reference"], problems)

    def test_malformed_references(self):
        cases = {
            'not-a-list': 'tests must be a list of "path#Name" strings',
            ('no-hash.py',): "tests reference 'no-hash.py' is not \"path#Name\"",
            ('a#b#c',): "tests reference 'a#b#c' is not \"path#Name\"",
            ('/etc/passwd#root',): "tests reference '/etc/passwd#root': path is not a normalized"
                                   " repository-relative path",
            ('scripts/../README.md#x',): "tests reference 'scripts/../README.md#x': path is not a normalized"
                                         " repository-relative path",
            ('./README.md#x',): "tests reference './README.md#x': path is not a normalized"
                                " repository-relative path",
            (TESTS + '#test-name',): "tests reference '%s#test-name': 'test-name' is not a symbol or method name"
                                     % TESTS,
            (TESTS + '#',): "tests reference '%s#': '' is not a symbol or method name" % TESTS,
            (TESTS + '#test_valid_fixture_passes', TESTS + '#test_valid_fixture_passes'):
                "tests reference '%s#test_valid_fixture_passes' is listed twice" % TESTS,
        }
        for value, message in cases.items():
            with self.subTest(value=value):
                problems = self.changed(lambda d: self.row(d, 'fixture.rfc9000.supported')
                                        .update(tests=list(value) if isinstance(value, tuple) else value))
                self.assertIn("row 'fixture.rfc9000.supported': " + message, problems)

    def test_untracked_file_on_disk_is_dangling(self):
        with tempfile.NamedTemporaryFile('w', suffix='.py', dir=ROOT / 'scripts' / 'security') as scratch:
            scratch.write('def test_valid_fixture_passes(): pass\n')
            scratch.flush()
            relative = Path(scratch.name).relative_to(ROOT).as_posix()
            problems = self.changed(lambda d: self.row(d, 'fixture.rfc9000.supported')
                                    .update(tests=[relative + '#test_valid_fixture_passes']))
        self.assertEqual(["row 'fixture.rfc9000.supported': tests reference '%s#test_valid_fixture_passes': %s is not"
                          " a file tracked by git" % (relative, relative)], problems)

    def test_names_match_whole_words_only(self):
        # "validat" is a prefix of "validate" and must not count as an occurrence
        problems = self.changed(lambda d: self.row(d, 'fixture.rfc9000.supported')
                                .update(implementation=[CHECKER + '#validat']))
        self.assertEqual(["row 'fixture.rfc9000.supported': implementation reference '%s#validat': 'validat' is"
                          " not declared in %s" % (CHECKER, CHECKER)], problems)

    def test_section_and_notes_types(self):
        problems = self.changed(lambda d: self.row(d, 'fixture.rfc9000.supported')
                                .update(standard_section=' ', notes=None))
        self.assertEqual(["row 'fixture.rfc9000.supported': standard_section must be a non-empty string",
                          "row 'fixture.rfc9000.supported': notes must be a string"], problems)

    def test_row_not_an_object(self):
        problems = self.changed(lambda d: d['rows'].append('fixture.z'))
        self.assertEqual(['rows[6]: a row must be an object'], problems)

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate key 'status'"):
            json.loads('{"status": "supported", "status": "partial"}', object_pairs_hook=coverage._unique_keys)


class ScratchTree:
    """A directory of source files, treated as tracked, for checks that must not touch the checkout."""

    def __init__(self, files: dict[str, str]):
        self._directory = tempfile.TemporaryDirectory()
        self.root = Path(self._directory.name)
        for path, text in files.items():
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_text(text, encoding='utf-8')
        self.tracked = set(files)

    def sources(self) -> coverage.Sources:
        return coverage.Sources(self.root, self.tracked)

    def close(self):
        self._directory.cleanup()


def supported_row(implementation, tests):
    return {'id': 'scratch.rfc9000.row', 'standard': 'RFC9000', 'standard_section': '16', 'role': 'both',
            'requirement_level': 'MUST', 'implementation': implementation, 'tests': tests, 'status': 'supported',
            'issue': None, 'notes': ''}


def ledger(*rows):
    return {'schema': coverage.SCHEMA, 'rows': list(rows)}


JAVA_SAMPLE = '''package p;

import java.util.List;

/** Mentions {@link #javadocOnly} and javadocOnly(). */
@SuppressWarnings({"a", "b"})
public final class Outer<T extends Comparable<T>, U> extends Base implements First, Second {
    // lineCommentOnly();
    /* blockCommentOnly(); */
    static final String STRING = "stringOnly(";
    static final String BLOCK = """
        textBlockOnly();
        """;
    static final char QUOTE = '"';
    private final List<String> items = List.of("x", "y");
    int[] array = {arrayElementCall(1)};
    static final int CAST = (int) castCall(1L);
    static final Object GENERIC = Outer.<String>genericCall();
    static final Runnable LAMBDA = () -> lambdaCall();
    static final int TERNARY = flag ? leftCall() : rightCall();
    static final boolean COMPARE = a < b && c > comparedOnly;
    static final java.util.Map<String, List<Integer>> NESTED = null;
    int first, second;

    Outer(int parameterOnly) {
        int localOnly = localCall(parameterOnly);
        other.memberCall();
        new Object() {
            void anonymousMember() {}
        };
        java.util.function.Supplier<String> s = new java.util.function.Supplier<>() {
            public String diamondMember() { return lambdaLocal(() -> { int inLambda = 1; }); }
        };
        for (Object o : new java.util.ArrayList<String>()) {
            loopCall(o);
        }
        class LocalType {
            void localTypeMember() {}
        }
    }

    @Deprecated
    @SafeVarargs(x = 1) Outer() {
        this(1);
    }

    public <V> V genericMethod() throws IllegalStateException, Thrown {
        return returnCall();
    }

    byte[] arrayMethod() { return null; }

    abstract void abstractMethod();

    static {
        staticBlockCall();
    }

    enum Kind {
        PLAIN, WITH_ARGS(1, callInEnumArgs(2)), WITH_BODY {
            @Override int weight() { return 2; }
        };

        Kind() {}
        Kind(int weight) {}
        int weight() { return 1; }
    }

    sealed interface Shape permits Circle {
        int SIDES = 0;
        double area();
    }

    record Circle(double radius) implements Shape {
        public Circle {
            check(radius);
        }
        public double area() { return radius; }
    }

    @interface Marker {
        String value() default "markerDefault";
    }
}
'''

JAVA_DECLARED = {
    'Outer', 'STRING', 'BLOCK', 'QUOTE', 'items', 'array', 'CAST', 'GENERIC', 'LAMBDA', 'TERNARY', 'COMPARE',
    'NESTED', 'first',
    'LocalType', 'localTypeMember', 'anonymousMember', 'diamondMember', 'genericMethod', 'arrayMethod',
    'abstractMethod', 'Kind', 'PLAIN',
    'WITH_ARGS', 'WITH_BODY', 'weight', 'Shape', 'SIDES', 'area', 'Circle', 'Marker', 'value',
}

PYTHON_SAMPLE = '''"""Mentions docstringOnly()."""
import os
CONSTANT = 1
annotated: int = 2
pair, (left, right) = 1, (2, 3)
# commentOnly()


def top():
    local = 'stringOnly'
    def inner():
        pass
    return local


async def coroutine():
    pass


class Klass:
    """classDocstringOnly"""
    attribute = 1

    def method(self):
        self.instance_attribute = os.sep
'''

PYTHON_DECLARED = {'CONSTANT', 'annotated', 'pair', 'left', 'right', 'top', 'inner', 'coroutine', 'Klass',
                   'attribute', 'method'}


class DeclarationTest(unittest.TestCase):
    """A reference names a declaration: a comment, string, call, local or parameter does not count."""

    def test_java_declarations(self):
        self.assertEqual(JAVA_DECLARED, coverage.java_declarations(JAVA_SAMPLE))

    def test_python_declarations(self):
        self.assertEqual(PYTHON_DECLARED, coverage.python_declarations(PYTHON_SAMPLE))

    def test_names_outside_declarations_are_dangling(self):
        tree = ScratchTree({'src/main/java/p/Outer.java': JAVA_SAMPLE, 'src/test/java/p/OuterTest.java': JAVA_SAMPLE,
                            'tools/sample.py': PYTHON_SAMPLE, 'tools/test_sample.py': PYTHON_SAMPLE})
        self.addCleanup(tree.close)
        sources = tree.sources()
        undeclared = {
            '.java': ('javadocOnly', 'lineCommentOnly', 'blockCommentOnly', 'stringOnly', 'textBlockOnly',
                      'arrayElementCall', 'castCall', 'genericCall', 'lambdaCall', 'leftCall', 'parameterOnly',
                      'localOnly', 'localCall', 'memberCall', 'lambdaLocal', 'inLambda', 'loopCall', 'o',
                      'returnCall', 'staticBlockCall',
                      'callInEnumArgs', 'check', 'radius', 'markerDefault', 'Base', 'First', 'Second', 'Thrown',
                      'second', 'List', 'comparedOnly', 'rightCall'),
            '.py': ('docstringOnly', 'commentOnly', 'stringOnly', 'local', 'classDocstringOnly',
                    'instance_attribute', 'os'),
        }
        paths = {'.java': ('src/main/java/p/Outer.java', 'src/test/java/p/OuterTest.java'),
                 '.py': ('tools/sample.py', 'tools/test_sample.py')}
        for suffix, names in undeclared.items():
            implementation, test = paths[suffix]
            for name in names:
                with self.subTest(suffix=suffix, name=name):
                    problems = coverage.validate(
                        ledger(supported_row([implementation + '#' + name], [test + '#' + name])), sources)
                    self.assertEqual(["row 'scratch.rfc9000.row': %s reference '%s#%s': %r is not declared in %s"
                                      % (field, path, name, name, path)
                                      for field, path in (('implementation', implementation), ('tests', test))],
                                     problems)

    def test_renamed_ledger_symbols_are_dangling(self):
        # The committed ledger cites read, tag and retry, which also occur in javadoc, comments and the
        # string ".retry"; renaming the declarations must leave those references dangling.
        committed = coverage.load(ROOT / coverage.DEFAULT_COVERAGE)
        cited = {ref.split('#')[0] for row in committed['rows'] for ref in row['implementation'] + row['tests']}
        renames = {
            'quic/src/main/java/io/github/mahmoudimus/quic/VarInt.java': ('read(', 'readRenamed('),
            'quic/src/main/java/io/github/mahmoudimus/quic/crypto/RetryIntegrity.java': ('tag(', 'tagRenamed('),
            'quic/src/test/java/io/github/mahmoudimus/quic/packet/PacketProtectionVectorsTest.java':
                ('void retry(', 'void retryRenamed('),
        }
        files = {}
        for path in cited:
            text = (ROOT / path).read_text(encoding='utf-8')
            if path in renames:
                old, new = renames[path]
                self.assertIn(old, text, path)
                text = text.replace(old, new)
            files[path] = text
        tree = ScratchTree(files)
        self.addCleanup(tree.close)
        problems = coverage.validate(committed, tree.sources())
        expected = [
            ('rfc9000.varint', 'implementation', 'quic/src/main/java/io/github/mahmoudimus/quic/VarInt.java', 'read'),
            ('rfc9001.retry.integrity-tag', 'implementation',
             'quic/src/main/java/io/github/mahmoudimus/quic/crypto/RetryIntegrity.java', 'tag'),
            ('rfc9001.retry.integrity-tag', 'tests',
             'quic/src/test/java/io/github/mahmoudimus/quic/packet/PacketProtectionVectorsTest.java', 'retry'),
        ]
        self.assertEqual(["row %r: %s reference '%s#%s': %r is not declared in %s"
                          % (rid, field, path, name, name, path) for rid, field, path, name in expected], problems)

    def test_unparseable_python_is_a_problem(self):
        tree = ScratchTree({'tools/test_broken.py': 'def broken(:\n', 'tools/fine.py': 'def fine():\n    pass\n'})
        self.addCleanup(tree.close)
        problems = coverage.validate(ledger(supported_row(['tools/fine.py#fine'], ['tools/test_broken.py#broken'])),
                                     tree.sources())
        self.assertEqual(1, len(problems), problems)
        self.assertRegex(problems[0], r"^row 'scratch.rfc9000.row': tests reference 'tools/test_broken.py#broken':"
                                      r" tools/test_broken.py does not parse \(.*, line 1\)$")


class EvidenceKindTest(unittest.TestCase):
    """References point at source files, and test references at test sources."""

    sources: coverage.Sources

    @classmethod
    def setUpClass(cls):
        cls.sources = sources()
        cls.valid = fixture('valid.json')

    def problems_for(self, field, refs):
        document = copy.deepcopy(self.valid)
        next(row for row in document['rows'] if row['id'] == 'fixture.rfc9000.supported')[field] = refs
        return coverage.validate(document, self.sources)

    def test_ledger_and_docs_are_not_evidence(self):
        # Each name does occur in its file, so only the file kind can reject it.
        for field, ref in (('tests', 'quic-interop/coverage.json#supported'),
                           ('tests', 'quic-interop/README.md#tests'),
                           ('implementation', 'quic-interop/README.md#implementation'),
                           ('implementation', '.github/workflows/ci.yml#quic')):
            with self.subTest(field=field, ref=ref):
                path = ref.split('#')[0]
                self.assertIn(ref.split('#')[1], (ROOT / path).read_text(encoding='utf-8'))
                self.assertEqual(["row 'fixture.rfc9000.supported': %s reference %r: %s is not a Java or Python"
                                  " source file" % (field, ref, path)], self.problems_for(field, [ref]))

    def test_tests_must_be_test_sources(self):
        for ref in ('quic/src/main/java/io/github/mahmoudimus/quic/connection/Connection.java#followVersion',
                    CHECKER + '#validate'):
            with self.subTest(ref=ref):
                self.assertEqual(["row 'fixture.rfc9000.supported': tests reference %r: %s is not a test source"
                                  " (src/test/ for Java, test_*.py for Python)" % (ref, ref.split('#')[0])],
                                 self.problems_for('tests', [ref]))

    def test_test_source_paths(self):
        for path, expected in (('quic/src/test/java/a/BTest.java', True), ('src/test/java/A.java', True),
                               ('quic/src/main/java/a/B.java', False), ('quic/test/java/A.java', False),
                               ('scripts/security/test_quic_coverage.py', True), ('tools/thing_test.py', True),
                               ('scripts/security/check_quic_coverage.py', False), ('test_x.java', False),
                               ('src/test/resources/x.py', False)):
            with self.subTest(path=path):
                self.assertEqual(expected, coverage.is_test_source(path))


class UnreadableSourceTest(unittest.TestCase):
    """A tracked file missing from the tree, or a root outside Git, is a reported problem, not a traceback."""

    def setUp(self):
        self.tree = ScratchTree({'src/main/java/p/Impl.java': 'class Impl { void impl() {} }\n'})
        self.addCleanup(self.tree.close)
        self.document = ledger(supported_row(['src/main/java/p/Impl.java#impl'],
                                             ['src/test/java/p/GoneTest.java#gone']))

    def test_tracked_file_missing_from_the_tree_is_a_problem(self):
        sources = coverage.Sources(self.tree.root, self.tree.tracked | {'src/test/java/p/GoneTest.java'})
        self.assertEqual(["row 'scratch.rfc9000.row': tests reference 'src/test/java/p/GoneTest.java#gone':"
                          " src/test/java/p/GoneTest.java is tracked by git but cannot be read (No such file or"
                          " directory)"], coverage.validate(self.document, sources))

    def test_missing_file_still_prints_the_summary(self):
        path = self.tree.root / 'coverage.json'
        path.write_text(json.dumps(self.document), encoding='utf-8')
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = coverage.main(['--root', str(self.tree.root), '--coverage', str(path)],
                               tracked=lambda root: self.tree.tracked | {'src/test/java/p/GoneTest.java'})
        self.assertEqual(1, rc, out.getvalue())
        self.assertIn('cannot be read', out.getvalue())
        self.assertTrue(out.getvalue().endswith('quic coverage: 1 row(s) (1 supported, 0 partial, 0 unsupported,'
                                                ' 0 unverified), 1 problem(s)\n'), out.getvalue())

    def test_root_outside_git_exits_one(self):
        path = self.tree.root / 'coverage.json'
        path.write_text(json.dumps(self.document), encoding='utf-8')
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = coverage.main(['--root', str(self.tree.root), '--coverage', str(path)])
        self.assertEqual(1, rc, out.getvalue())
        lines = out.getvalue().splitlines()
        self.assertEqual(2, len(lines), lines)
        self.assertIn('git ls-files failed: fatal: not a git repository', lines[0])
        self.assertEqual('quic coverage: cannot list the files git tracks', lines[1])

    def test_git_that_cannot_run_exits_one(self):
        def no_git(root):
            raise coverage.TrackedFilesError('cannot run git: [Errno 2] No such file or directory')
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = coverage.main(['--root', str(ROOT)], tracked=no_git)
        self.assertEqual(1, rc)
        self.assertIn('cannot run git', out.getvalue())


class CoverageCommandTest(unittest.TestCase):
    def run_main(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = coverage.main(['--root', str(ROOT), *argv])
        return rc, out.getvalue()

    def test_committed_ledger_passes(self):
        rc, out = self.run_main()
        self.assertEqual(0, rc, out)
        self.assertRegex(out, r'quic coverage: \d+ row\(s\) .*, 0 problem\(s\)\n$')

    def test_valid_fixture_exits_zero(self):
        rc, out = self.run_main('--coverage', str(FIXTURES / 'valid.json'))
        self.assertEqual(0, rc, out)
        self.assertIn('quic coverage: 6 row(s) (1 supported, 1 partial, 3 unsupported, 1 unverified), 0 problem(s)',
                      out)

    def test_every_negative_fixture_exits_one(self):
        for path in sorted(FIXTURES.glob('*.json')):
            if path.name == 'valid.json':
                continue
            with self.subTest(fixture=path.name):
                rc, out = self.run_main('--coverage', str(path))
                self.assertEqual(1, rc, out)
                self.assertIn(', 1 problem(s)', out)

    def test_unreadable_ledger_exits_one(self):
        with tempfile.TemporaryDirectory() as directory:
            broken = Path(directory) / 'coverage.json'
            broken.write_text('{"schema": "microproxy.quic-coverage/1", "schema": "x", "rows": []}')
            rc, out = self.run_main('--coverage', str(broken))
            self.assertEqual(1, rc)
            self.assertIn("duplicate key 'schema'", out)
            rc, out = self.run_main('--coverage', str(Path(directory) / 'absent.json'))
            self.assertEqual(1, rc)
            self.assertIn('quic coverage: unreadable ledger', out)


# The TESTCASE value the QUIC Interop Runner hands each endpoint, as (client, server), for its 22
# functional cases (testcases_quic.TESTCASES_QUIC and testname(Perspective) at RUNNER_COMMIT, the
# runner of the recorded results). A case can send the two roles different values: keyupdate gives
# the server transfer, and connectionmigration gives the client transfer.
RUNNER_COMMIT = 'a1004d4b60a6894ea33736a555f294c663e54b22'
RUNNER_TESTCASES = {
    'amplificationlimit': ('transfer', 'transfer'),
    'blackhole': ('transfer', 'transfer'),
    'chacha20': ('chacha20', 'chacha20'),
    'connectionmigration': ('transfer', 'connectionmigration'),
    'ecn': ('ecn', 'ecn'),
    'handshake': ('handshake', 'handshake'),
    'handshakecorruption': ('multiconnect', 'multiconnect'),
    'handshakeloss': ('multiconnect', 'multiconnect'),
    'http3': ('http3', 'http3'),
    'ipv6': ('transfer', 'transfer'),
    'keyupdate': ('keyupdate', 'transfer'),
    'longrtt': ('handshake', 'handshake'),
    'multiplexing': ('transfer', 'transfer'),
    'rebind-addr': ('transfer', 'transfer'),
    'rebind-port': ('transfer', 'transfer'),
    'resumption': ('resumption', 'resumption'),
    'retry': ('retry', 'retry'),
    'transfer': ('transfer', 'transfer'),
    'transfercorruption': ('transfer', 'transfer'),
    'transferloss': ('transfer', 'transfer'),
    'v2': ('v2', 'v2'),
    'zerortt': ('zerortt', 'zerortt'),
}
# Rows outside runner.* that record a runner case.
RUNNER_CASE_ALIASES = {'migration.preferred-address.runner': 'connectionmigration'}
WRAPPER = ROOT / 'quic-interop' / 'run_endpoint.sh'
CONNECTION = 'quic/src/main/java/io/github/mahmoudimus/quic/connection/Connection.java'
TRANSPORT_CONFIG = 'quic/src/main/java/io/github/mahmoudimus/quic/connection/TransportConfig.java'


def committed_rows() -> dict[str, dict]:
    return {row['id']: row for row in coverage.load(ROOT / coverage.DEFAULT_COVERAGE)['rows']}


def roles(row) -> tuple[str, ...]:
    return ('client', 'server') if row['role'] == 'both' else (row['role'],)


def wrapper_exit(role: str, testcase: str) -> int:
    """Runs the image wrapper's dispatch with a stub java: 0 if it starts the endpoint, else its exit."""
    with tempfile.TemporaryDirectory() as directory:
        java = Path(directory) / 'java'
        java.write_text('#!/bin/sh\nexit 0\n')
        java.chmod(0o755)
        env = {'PATH': directory + os.pathsep + os.environ.get('PATH', ''), 'ROLE': role, 'TESTCASE': testcase,
               'MICROPROXY_INTEROP_SKIP_SETUP': '1'}
        return subprocess.run(['bash', str(WRAPPER)], env=env, capture_output=True, text=True,
                              timeout=10).returncode


def peer_refused(result: dict, role: str) -> bool:
    """Whether a runner result is the peer's exit 127 rather than MicroProxy's: the peer's container exited 127
    and MicroProxy's (the container of its role) did not. Results without container exits count as MicroProxy's."""
    exits = result.get('container_exits', {})
    peer = 'client' if role == 'server' else 'server'
    return exits.get(peer) == 127 and role in exits and exits[role] != 127


class CommittedRunnerRowsTest(unittest.TestCase):
    """Each runner row's status must follow from the TESTCASE its role receives: unsupported exactly
    where the wrapper exits 127."""

    rows: dict[str, dict]

    @classmethod
    def setUpClass(cls):
        cls.rows = committed_rows()

    def runner_rows(self):
        for row_id, row in self.rows.items():
            parts = row_id.split('.')
            if parts[0] == 'runner':
                self.assertIn(len(parts), (2, 3), row_id)
                if len(parts) == 3:
                    self.assertEqual(parts[2], row['role'], row_id)
                yield parts[1], row
            elif row_id in RUNNER_CASE_ALIASES:
                yield RUNNER_CASE_ALIASES[row_id], row

    def test_the_table_is_the_runner_of_the_recorded_results(self):
        results = json.loads((ROOT / 'quic-interop' / 'results' / '2026-10-28.json').read_text())
        self.assertEqual(RUNNER_COMMIT, results['runner_commit'])
        self.assertEqual(22, len(RUNNER_TESTCASES))

    def test_every_case_and_role_has_exactly_one_runner_row(self):
        seen: dict[tuple[str, str], str] = {}
        for row_id, row in self.rows.items():
            if not row_id.startswith('runner.'):
                continue
            case = row_id.split('.')[1]
            self.assertIn(case, RUNNER_TESTCASES, row_id)
            for role in roles(row):
                self.assertNotIn((case, role), seen, row_id)
                seen[(case, role)] = row_id
        self.assertEqual({(case, role) for case in RUNNER_TESTCASES for role in ('client', 'server')}, set(seen))

    def test_unsupported_exactly_where_the_wrapper_exits_127(self):
        exits: dict[tuple[str, str], int] = {}
        for case, row in self.runner_rows():
            for role in roles(row):
                testcase = RUNNER_TESTCASES[case][role == 'server']
                if (role, testcase) not in exits:
                    exits[(role, testcase)] = wrapper_exit(role, testcase)
                rc = exits[(role, testcase)]
                with self.subTest(row=row['id'], role=role, testcase=testcase):
                    self.assertIn(rc, (0, 127))
                    self.assertEqual(rc == 127, row['status'] == 'unsupported',
                                     '%s: the %s receives TESTCASE=%s and the wrapper exits %d, but the row is %s'
                                     % (row['id'], role, testcase, rc, row['status']))
        self.assertIn(('client', 'transfer'), exits)
        self.assertEqual(0, exits[('server', 'connectionmigration')])

    def test_runner_rows_follow_the_case_scoped_results(self):
        # A result file with a case_scope was run to measure those cases; each runner row for a case and
        # role it records as succeeded or unsupported must have that status and name the file.
        checked = 0
        for path in sorted((ROOT / 'quic-interop' / 'results').glob('*.json')):
            document = json.loads(path.read_text(encoding='utf-8'))
            if 'case_scope' not in document:
                continue
            for run in document['runs']:
                role = 'server' if run['servers'] == ['microproxy'] else 'client'
                for result in run['results']:
                    status = {'succeeded': 'supported', 'unsupported': 'unsupported'}.get(result['result'])
                    if status == 'unsupported' and peer_refused(result, role):
                        status = None
                    rows = [row for case, row in self.runner_rows() if case == result['name'] and role in roles(row)]
                    self.assertTrue(rows, (path.name, run['name']))
                    for row in rows:
                        with self.subTest(file=path.name, run=run['name'], row=row['id']):
                            if status is not None:
                                self.assertEqual(status, row['status'], row['notes'])
                            self.assertIn(path.name, row['notes'])
                            checked += 1
        self.assertGreaterEqual(checked, 3)

    def test_only_the_endpoints_own_exit_127_makes_a_result_unsupported_for_it(self):
        # A peer that exits 127 says nothing about MicroProxy's support for the case.
        self.assertTrue(peer_refused({'container_exits': {'client': 127, 'server': 143}}, 'server'))
        self.assertTrue(peer_refused({'container_exits': {'server': 127, 'client': 137}}, 'client'))
        self.assertFalse(peer_refused({'container_exits': {'server': 127, 'client': 137}}, 'server'))
        self.assertFalse(peer_refused({'container_exits': {'server': 127, 'client': 127}}, 'client'))
        self.assertFalse(peer_refused({}, 'server'))

    def test_the_wrapper_probe_tells_the_two_outcomes_apart(self):
        self.assertEqual(0, wrapper_exit('client', 'transfer'))
        self.assertEqual(127, wrapper_exit('client', 'versionnegotiation'))
        self.assertEqual(127, wrapper_exit('server', 'keyupdate'))


class CommittedCryptoBufferRowsTest(unittest.TestCase):
    """Rows about receive-side CRYPTO buffering must cite the check that raises CRYPTO_BUFFER_EXCEEDED
    and the configured bound it compares against, not send-side CRYPTO constants."""

    def receive_bound(self):
        source = (ROOT / CONNECTION).read_text()
        check = re.search(r'if \(([^\n]*) > config\.(\w+)\) \{\s*\n\s*throw new QuicException\('
                          r'QuicException\.CRYPTO_BUFFER_EXCEEDED', source)
        self.assertIsNotNone(check)
        methods = list(re.finditer(r'\n    (?=\S)(?:private |public |protected |static |final )*[\w<>\[\], .]+ (\w+)\('
                                   r'[^)]*\)(?: throws [\w, .]+)? \{\n', source[:check.start()]))
        self.assertTrue(methods)
        start = methods[-1].end()
        depth, end = 1, start
        while depth:
            depth += {'{': 1, '}': -1}.get(source[end], 0)
            end += 1
        return methods[-1].group(1), check.group(2), source[start:end]

    def test_crypto_buffer_rows_cite_the_receive_check(self):
        method, field, body = self.receive_bound()
        self.assertEqual(('readCrypto', 'cryptoBufferSize'), (method, field))
        rows = [row for row in committed_rows().values()
                if 'CRYPTO buffering' in row['notes'] or 'CRYPTO_BUFFER_EXCEEDED' in row['notes']
                or any(ref.startswith(CONNECTION + '#') and 'crypto' in ref.split('#')[1].lower()
                       for ref in row['implementation'])]
        self.assertEqual({'rfc9000.handshake.crypto-buffering', 'rfc9000.limits.peer-driven-memory'},
                         {row['id'] for row in rows})
        for row in rows:
            with self.subTest(row=row['id']):
                self.assertIn('%s#%s' % (CONNECTION, method), row['implementation'])
                self.assertIn('%s#%s' % (TRANSPORT_CONFIG, field), row['implementation'])
                for ref in row['implementation']:
                    path, name = ref.split('#')
                    if path == CONNECTION and 'crypto' in name.lower() and name != method:
                        self.assertRegex(body, r'\b%s\b' % re.escape(name),
                                         '%s cites %s, which %s does not use' % (row['id'], name, method))

    def test_the_documented_bound_is_the_default(self):
        default = re.search(r'private int cryptoBufferSize = (\d+) \* 1024;', (ROOT / TRANSPORT_CONFIG).read_text())
        self.assertIsNotNone(default)
        self.assertIn('%s KiB' % default.group(1), committed_rows()['rfc9000.handshake.crypto-buffering']['notes'])


FEATURE_MATRIX = ROOT / 'docs' / 'reference' / 'quic-feature-matrix.md'
QUIC_MAIN = 'quic/src/main/java/io/github/mahmoudimus/quic/'
QUIC_TEST = 'quic/src/test/java/io/github/mahmoudimus/quic/'


def declares(path: str, name: str) -> bool:
    return name in coverage.java_declarations((ROOT / path).read_text(encoding='utf-8'))


class CommittedRowsFollowTheCodeTest(unittest.TestCase):
    """Rows written before the code that closes them must move with it: a row may not call a
    feature missing once its code and tests are in the tree, and the feature matrix must show the
    ledger's role, level and status for each row it lists."""

    rows: dict[str, dict]

    @classmethod
    def setUpClass(cls):
        cls.rows = committed_rows()

    def test_feature_matrix_rows_match_the_ledger(self):
        row = re.compile(r'^\| `([a-z0-9.-]+)` \| (\w+) \| ([\w-]+) \| `(\w+)` \|')
        listed = 0
        for line in FEATURE_MATRIX.read_text(encoding='utf-8').splitlines():
            match = row.match(line)
            if match is None:
                continue
            listed += 1
            ledger = self.rows.get(match.group(1))
            with self.subTest(row=match.group(1)):
                self.assertIsNotNone(ledger, 'the feature matrix lists a row the ledger does not have')
                self.assertEqual((ledger['role'], ledger['requirement_level'], ledger['status']),
                                 match.group(2, 3, 4))
        self.assertGreater(listed, 0)

    def test_blocking_stream_priority_rows_follow_quic_stream(self):
        stream = QUIC_MAIN + 'QuicStream.java'
        queue = QUIC_MAIN + 'connection/PendingStreamsQueue.java'
        loopback = QUIC_TEST + 'StreamPriorityLoopbackTest.java'
        self.assertTrue(declares(stream, 'setPriority'))
        self.assertTrue(declares(queue, 'requeue'))
        facade = self.rows['streams.priority.facade']
        self.assertEqual('supported', facade['status'], facade['notes'])
        self.assertIn(stream + '#setPriority', facade['implementation'])
        self.assertIn(loopback + '#raisedStreamCompletesFirstUnderConcurrentWriters', facade['tests'])
        queued = self.rows['streams.priority.reprioritize-queued']
        self.assertEqual('supported', queued['status'], queued['notes'])
        self.assertIn(queue + '#requeue', queued['implementation'])
        self.assertIn(loopback + '#raisedStreamCompletesFirstUnderConcurrentWriters', queued['tests'])
        self.assertNotIn('one more send', queued['notes'])

    def test_version_two_ticket_row_follows_the_version_keyed_cache(self):
        self.assertTrue(declares(QUIC_MAIN + 'connection/Connection.java', 'cacheKey'))
        tickets = self.rows['vn.v2.tickets-and-tokens']
        self.assertIn(QUIC_TEST + 'connection/CompatibleVersionNegotiationTest.java'
                      '#ticketsAndTokensOfAVersion2ConnectionDoNotStartAVersion1One', tickets['tests'])
        self.assertNotIn('server name only', tickets['notes'])
        self.assertNotEqual('unsupported', tickets['status'])
        # RFC 9369 section 5 also binds the server, whose tickets and tokens carry no version yet.
        for path in ('tls/ServerTicket.java', 'token/TokenPayload.java'):
            if 'QuicVersion' not in (ROOT / (QUIC_MAIN + path)).read_text(encoding='utf-8'):
                self.assertNotEqual('supported', tickets['status'], path)

    def test_server_version_rows_follow_server_compatible_negotiation(self):
        config = QUIC_MAIN + 'connection/ServerConfig.java'
        if not declares(config, 'compatibleVersionNegotiation'):
            return
        tests = QUIC_TEST + 'connection/ServerVersionNegotiationTest.java'
        for name in ('vn.server.selection', 'vn.server.version-information'):
            row = self.rows[name]
            with self.subTest(row=name):
                self.assertNotEqual('unsupported', row['status'], row['notes'])
                self.assertTrue(any(test.startswith(tests + '#') for test in row['tests']), row['tests'])
                self.assertNotIn('never', row['notes'])

    def test_client_version_rows_follow_client_compatible_negotiation(self):
        # The client gained compatible versions without a profile and a bounded Version Negotiation restart
        # (ClientConfig); the rows, the feature matrix and the endpoint README may not describe the client before it.
        config = QUIC_MAIN + 'connection/ClientConfig.java'
        if not declares(config, 'compatibleVersions'):
            return
        tests = QUIC_TEST + 'connection/CompatibleVersionNegotiationTest.java'
        follow = self.rows['vn.client.compatible-follow']
        info = self.rows['vn.v2.version-information']
        validation = self.rows['vn.client.downgrade-validation']
        for row in (follow, info, validation):
            with self.subTest(row=row['id']):
                self.assertIn(config + '#compatibleVersions', row['implementation'])
                self.assertTrue(any(test.startswith(tests + '#') for test in row['tests']), row['tests'])
                self.assertNotIn('offers none', row['notes'])
                self.assertNotIn('Only a client with a transport parameter profile', row['notes'])
                self.assertNotIn('only when offered versions are non-empty', row['notes'])
                self.assertNotIn('no test covers', row['notes'])
                self.assertNotIn('no connection test covers', row['notes'])
        matrix = FEATURE_MATRIX.read_text(encoding='utf-8')
        self.assertNotIn('only when a transport parameter profile offers versions', matrix)
        self.assertNotIn('only profiled clients', matrix)
        self.assertNotIn('only when versions were offered', matrix)
        if declares(config, 'versionNegotiationRestart'):
            restart = self.rows['vn.client.restart']
            self.assertNotEqual('unsupported', restart['status'], restart['notes'])
            self.assertIn(QUIC_MAIN + 'connection/Endpoint.java#restartAfterVersionNegotiation',
                          restart['implementation'])
            self.assertIn(QUIC_TEST + 'VersionNegotiationRestartLoopbackTest.java'
                          '#connectRestartsInVersion1AfterVersionNegotiation', restart['tests'])
            self.assertNotIn('never selects', restart['notes'])
            self.assertNotIn('no new first flight', matrix)
            readme = (ROOT / 'quic-interop' / 'README.md').read_text(encoding='utf-8')
            self.assertNotIn('without automatic retry', readme)

    def test_supported_rows_clear_their_gap_issue(self):
        for row_id, row in self.rows.items():
            if row['status'] == 'supported':
                with self.subTest(row=row_id):
                    self.assertIsNone(row['issue'], '%s is supported but still names issue #%s' % (row_id, row['issue']))

    def test_preferred_address_fallback_follows_adapter_tests(self):
        adapter_test = 'quic-interop/src/test/java/io/github/mahmoudimus/quic/interop/InteropEndpointTest.java'
        methods = (
            'unreachablePreferredAddressLeavesTheClientOnTheOriginalPath',
            'validationAfterTheProbeDeadlineIsIgnored',
            'lateValidationBeforeTheDeadlineStillMoves',
        )
        for method in methods:
            self.assertTrue(declares(adapter_test, method), method)
        fallback = self.rows['migration.preferred-address.fallback']
        self.assertEqual('supported', fallback['status'], fallback['notes'])
        self.assertIsNone(fallback['issue'])
        for method in methods:
            self.assertIn('%s#%s' % (adapter_test, method), fallback['tests'])
        self.assertNotIn('no test covers an unreachable or late-validating preferred address', fallback['notes'])
        matrix = FEATURE_MATRIX.read_text(encoding='utf-8')
        self.assertNotIn('| `migration.preferred-address.fallback` |', matrix)

    def test_closeout_docs_and_ledger_match_merged_features(self):
        for row_id, row in self.rows.items():
            if row_id.startswith('reset-stream-at.'):
                with self.subTest(row=row_id):
                    self.assertEqual('supported', row['status'], row['notes'])
                    self.assertIsNone(row['issue'])
                    self.assertTrue(row['tests'])
        for row_id in ('ecn.sans-io', 'ecn.socket-marking', 'ecn.socket-reading', 'runner.ecn'):
            with self.subTest(row=row_id):
                self.assertEqual('supported', self.rows[row_id]['status'], self.rows[row_id]['notes'])
                self.assertIsNone(self.rows[row_id]['issue'])
                self.assertTrue(self.rows[row_id]['tests'])
        unverified_runner = (
            'runner.amplificationlimit', 'runner.blackhole', 'runner.handshakecorruption', 'runner.handshakeloss',
            'runner.longrtt', 'runner.multiplexing', 'runner.rebind-addr', 'runner.rebind-port',
            'runner.transfercorruption', 'runner.transferloss',
        )
        for row_id in unverified_runner:
            with self.subTest(row=row_id):
                row = self.rows[row_id]
                self.assertEqual('unverified', row['status'])
                self.assertEqual(258, row['issue'])
                self.assertIn('2026-12-11-baseline.json', row['notes'])
        matrix = FEATURE_MATRIX.read_text(encoding='utf-8')
        for manifest in ('2026-10-28.json', '2026-12-11-baseline.json', '2026-12-11-connectionmigration.json',
                         '2026-12-11-v2.json', '2026-12-11-ecn.json'):
            self.assertIn(manifest, matrix)
        self.assertNotIn('Current main has not been run against the runner since', matrix)
        quic_readme = (ROOT / 'quic' / 'README.md').read_text(encoding='utf-8')
        self.assertNotIn('RFC 9368 support is partial', quic_readme)
        self.assertNotIn("runner's negotiation case remain unverified", quic_readme)
        self.assertNotIn('With the public configuration that is a client using the Firefox 159 profile', quic_readme)
        interop_readme = (ROOT / 'quic-interop' / 'README.md').read_text(encoding='utf-8')
        self.assertNotIn('Complete client/server conformance remains unverified', interop_readme)
        formal_security = (ROOT / 'docs' / 'formal-security.md').read_text(encoding='utf-8')
        self.assertNotIn('most of the server-side rules are not implemented yet', formal_security)
        predelta = re.search(r'\[declared pre-release delta\].*?(?:\n\n|\Z)', formal_security, re.S)
        self.assertIsNotNone(predelta)
        self.assertIn('#116', predelta.group(0))


    def java_method_bodies(self, rel_path: str, method_name: str) -> str:
        source = (ROOT / rel_path).read_text(encoding='utf-8')
        matches = list(re.finditer(
            r'\n    (?:private |public |protected |static |final )*[\w<>\[\], .]+ %s\([^)]*\)'
            r'(?: throws [\w, .]+)? \{\n' % re.escape(method_name),
            source,
        ))
        self.assertTrue(matches, '%s#%s not found' % (rel_path, method_name))
        bodies = []
        for match in matches:
            start = match.end()
            depth, end = 1, start
            while depth:
                depth += {'{': 1, '}': -1}.get(source[end], 0)
                end += 1
            bodies.append(source[start:end])
        return '\n'.join(bodies)

    def java_method_body(self, rel_path: str, method_name: str) -> str:
        return self.java_method_bodies(rel_path, method_name)

    def test_client_vn_packet_row_tracks_retry_guard_and_f7_blocker_count(self):
        vn_body = self.java_method_body(CONNECTION, 'handleVersionNegotiation')
        self.assertRegex(vn_body, r'\bretryReceived\b')
        self.assertRegex(vn_body, r'\binitialDcid\b')
        self.assertRegex(vn_body, r'\bhandshakeCid\b')

        vn_test = QUIC_TEST + 'connection/CompatibleVersionNegotiationTest.java'
        conn_test = QUIC_TEST + 'connection/ConnectionTest.java'
        expected_tests = (
            conn_test + '#versionNegotiateClient',
            conn_test + '#versionNegotiationListingOurVersionIsIgnored',
            vn_test + '#versionNegotiationAfterValidRetryIsIgnored',
            vn_test + '#versionNegotiationAfterProcessedInitialOrHandshakeIsIgnored',
            vn_test + '#versionNegotiationWithMismatchedConnectionIdsIsDiscarded',
        )
        vn_row = self.rows['vn.client.vn-packet']
        self.assertEqual('supported', vn_row['status'], vn_row['notes'])
        self.assertIsNone(vn_row['issue'])
        for ref in expected_tests:
            path, name = ref.split('#')
            self.assertTrue(declares(path, name), ref)
            self.assertIn(ref, vn_row['tests'])
        self.assertNotIn('does not check retryReceived', vn_row['notes'])

        matrix = FEATURE_MATRIX.read_text(encoding='utf-8')
        normalized_matrix = ' '.join(matrix.split())
        self.assertNotIn('| `vn.client.vn-packet` |', matrix)
        self.assertIn('how the client handles one (`vn.client.vn-packet`', normalized_matrix)

        counts = {
            status: sum(1 for row in self.rows.values() if row['status'] == status)
            for status in coverage.STATUSES
        }
        self.assertEqual({'supported': 112, 'partial': 1, 'unsupported': 1, 'unverified': 11}, counts)
        self.assertIn(
            'Current ledger totals (%d rows): %d `supported`, %d `partial`, %d `unsupported`, %d `unverified`.'
            % (len(self.rows), counts['supported'], counts['partial'], counts['unsupported'], counts['unverified']),
            normalized_matrix,
        )

        unresolved_owned = sorted(
            row_id for row_id, row in self.rows.items()
            if row['status'] != 'supported' and row['requirement_level'] in coverage.OWNED_LEVELS
        )
        unresolved_must = sorted(
            row_id for row_id, row in self.rows.items()
            if row['status'] != 'supported' and row['requirement_level'] == 'MUST'
        )
        self.assertEqual(['vn.v2.version-information'], unresolved_must)
        self.assertEqual(11, len(unresolved_owned))
        f7_clause = re.search(r'F7 closes only once .*?--require-resolved`\.', normalized_matrix)
        self.assertIsNotNone(f7_clause, 'F7 closure clause missing from feature matrix')
        self.assertIn('all 11 remaining `MUST` and `promised-optional` ledger gaps', f7_clause.group(0))
        self.assertIn('`vn.v2.version-information`', f7_clause.group(0))
        for closed_id in (
            'rfc9000.address-validation.retry',
            'rfc9000.handshake.crypto-buffering',
            'rfc9000.streams.state-errors',
            'rfc9001.key-update-error',
            'rfc9001.keys.aead-limits',
            'vn.client.vn-packet',
        ):
            self.assertNotIn('`%s`' % closed_id, f7_clause.group(0))

    def test_formal_security_predelta_names_every_verified_by_job(self):
        predelta_path = ROOT / 'formal' / 'source' / 'epochs' / 'keccak-006-predelta' / 'pre-release.json'
        predelta_doc = json.loads(predelta_path.read_text(encoding='utf-8'))
        workflow = (ROOT / '.github' / 'workflows' / 'formal-security.yml').read_text(encoding='utf-8')
        formal_jobs: list[str] = []
        for entry in predelta_doc['verified_by']:
            if entry.startswith('formal-security.yml '):
                names = entry[len('formal-security.yml '):].split(':', 1)[0]
                for job in names.split(','):
                    job = job.strip()
                    if job and job not in formal_jobs:
                        formal_jobs.append(job)
        self.assertIn('dafny-native-codec-sampling', formal_jobs)
        formal_security = (ROOT / 'docs' / 'formal-security.md').read_text(encoding='utf-8')
        predelta_para = re.search(r'\[declared pre-release delta\].*?(?:\n\n|\Z)', formal_security, re.S)
        self.assertIsNotNone(predelta_para)
        self.assertIn('#252', predelta_para.group(0))
        self.assertIn('(16)-(17)', predelta_para.group(0))
        for job in formal_jobs:
            with self.subTest(job=job):
                self.assertRegex(workflow, r'(?m)^  %s:' % re.escape(job))
                self.assertIn('`%s`' % job, predelta_para.group(0),
                              'docs/formal-security.md pre-release delta paragraph omits %s' % job)

    def test_feature_matrix_baseline_amplificationlimit_qualifies_unprivileged_causes(self):
        baseline = json.loads((ROOT / 'quic-interop' / 'results' / '2026-12-11-baseline.json').read_text(encoding='utf-8'))
        summary = {
            (entry['condition'], entry['run'], entry['test']): entry
            for entry in baseline['repetition_summary']
        }
        unpriv = summary[('baseline', 'quic_go_client', 'amplificationlimit')]
        root_diag = summary[('diagnostic_root_runner', 'quic_go_client', 'amplificationlimit')]
        self.assertEqual((6, 0, 6), (unpriv['attempts'], unpriv['succeeded'], unpriv['failed']))
        self.assertEqual({'client_exit_1': 5, 'runner_cannot_read_client_download_eacces': 1}, unpriv['causes'])
        self.assertEqual((6, 2, 4), (root_diag['attempts'], root_diag['succeeded'], root_diag['failed']))
        self.assertEqual({'client_exit_1': 4}, root_diag['causes'])

        matrix = FEATURE_MATRIX.read_text(encoding='utf-8')
        normalized_matrix = ' '.join(matrix.split())
        self.assertNotIn('`amplificationlimit` against quic-go (5/6 unprivileged', normalized_matrix)
        amp_clause = re.search(r'`amplificationlimit` against quic-go \([^)]*\)', normalized_matrix)
        self.assertIsNotNone(amp_clause, 'quic-go amplificationlimit summary missing from feature matrix')
        self.assertIn('6/6 unprivileged', amp_clause.group(0))
        self.assertIn('5/6', amp_clause.group(0))
        self.assertIn('timed out', amp_clause.group(0))
        self.assertIn('1/6 `EACCES`', amp_clause.group(0))
        self.assertIn('4/6 root diagnostic', amp_clause.group(0))

        amp_notes = self.rows['runner.amplificationlimit']['notes']
        self.assertIn('6/6 unprivileged', amp_notes)
        self.assertIn('1/6 EACCES', amp_notes)

    def test_stream_state_errors_row_tracks_stop_sending_reset_fix(self):
        streams_path = QUIC_MAIN + 'connection/StreamsState.java'
        send_path = QUIC_MAIN + 'connection/Send.java'
        stop_body = self.java_method_body(streams_path, 'receivedStopSending')
        conn_source = (ROOT / CONNECTION).read_text(encoding='utf-8')
        self.assertRegex(stop_body, r'\bresetSend\s*\(')
        self.assertRegex(stop_body, r'SendState\.RESET_SENT')
        self.assertRegex(stop_body, r'\bstoppedReset\s*=\s*true')
        self.assertRegex(conn_source, r'case Frame\.StopSending\s+\w+\s*->\s*streams\.receivedStopSending\(\w+,\s*pending\);')

        row = self.rows['rfc9000.streams.state-errors']
        self.assertEqual('supported', row['status'], row['notes'])
        self.assertIsNone(row['issue'])
        for ref in (
            streams_path + '#receivedStopSending',
            streams_path + '#resetSend',
            send_path + '#stoppedReset',
        ):
            self.assertIn(ref, row['implementation'])
        expected_tests = (
            QUIC_TEST + 'connection/ConnectionTest.java#stopSendingInReadyOrSendTransmitsResetStreamWithoutApplicationReset',
            QUIC_TEST + 'connection/StreamLifecycleTest.java#stopSendingStopsWritesAndFinish',
            QUIC_TEST + 'connection/StreamLifecycleTest.java#stopSendingInSendQueuesResetStreamWithFinalSizeAndLeavesDataSentAlone',
            QUIC_TEST + 'connection/StreamLifecycleTest.java#stopSendingAfterLocalResetOrFinishKeepsClosedStreamConsistent',
            QUIC_TEST + 'connection/StreamsStateTest.java#sendStopped',
            QUIC_TEST + 'connection/PartialResetTest.java#afterStopSendingTheReliableSizeIsZero',
        )
        for ref in expected_tests:
            path, name = ref.split('#')
            self.assertTrue(declares(path, name), ref)
            self.assertIn(ref, row['tests'])
        self.assertNotIn('unless the application explicitly calls', row['notes'])

        matrix = FEATURE_MATRIX.read_text(encoding='utf-8')
        self.assertNotIn('| `rfc9000.streams.state-errors` |', matrix)
        tla_readme = (ROOT / 'formal' / 'tla' / 'README.md').read_text(encoding='utf-8')
        self.assertNotIn('`STOP_SENDING` row above is unchanged', ' '.join(tla_readme.split()))

    def test_retry_row_tracks_retry_packet_version_check(self):
        retry_body = self.java_method_body(CONNECTION, 'handleRetry')
        self.assertRegex(retry_body, r'\bp\.version\s*\(\)\s*!=\s*version\b')

        vn_test = QUIC_TEST + 'connection/CompatibleVersionNegotiationTest.java'
        retry_row = self.rows['rfc9000.address-validation.retry']
        self.assertEqual('supported', retry_row['status'], retry_row['notes'])
        self.assertIsNone(retry_row['issue'])
        for method in (
            'forgedVersion2RetryWithValidV2TagIsDiscardedByVersion1Client',
            'secondRetryAndRetryAfterInitialAreDiscarded',
        ):
            self.assertTrue(declares(vn_test, method), method)
            self.assertIn('%s#%s' % (vn_test, method), retry_row['tests'])
        self.assertNotIn('never checks p.version()', retry_row['notes'])

        matrix = FEATURE_MATRIX.read_text(encoding='utf-8')
        self.assertNotIn('| `rfc9000.address-validation.retry` |', matrix)
        follow_notes = self.rows['vn.client.compatible-follow']['notes']
        self.assertNotIn('bypass the long-header version check', follow_notes)
        self.assertNotIn('partial gap', follow_notes)
        self.assertIn('rfc9000.address-validation.retry', follow_notes)
        tag_notes = self.rows['rfc9001.retry.integrity-tag']['notes']
        self.assertNotIn('does not check p.version()', tag_notes)
        self.assertNotIn('partial gap', tag_notes)
        self.assertIn('rfc9000.address-validation.retry', tag_notes)
        tla_readme = (ROOT / 'formal' / 'tla' / 'README.md').read_text(encoding='utf-8')
        self.assertNotIn('Retry gaps in the first and third rows are unchanged', ' '.join(tla_readme.split()))

    def test_crypto_buffering_key_update_aead_limits_and_pto_follow_post252_code(self):
        conn_test = QUIC_TEST + 'connection/ConnectionTest.java'
        mig_test = QUIC_TEST + 'connection/MigrationTest.java'
        matrix = FEATURE_MATRIX.read_text(encoding='utf-8')

        # rfc9000.handshake.crypto-buffering
        crypto_row = self.rows['rfc9000.handshake.crypto-buffering']
        self.assertEqual('supported', crypto_row['status'], crypto_row['notes'])
        self.assertIsNone(crypto_row['issue'])
        crypto_test_ref = conn_test + '#outOfOrderCryptoPastBufferLimitClosesWithCryptoBufferExceeded'
        self.assertTrue(declares(conn_test, 'outOfOrderCryptoPastBufferLimitClosesWithCryptoBufferExceeded'))
        self.assertIn(crypto_test_ref, crypto_row['tests'])
        self.assertNotIn('no connection test', crypto_row['notes'].lower())
        self.assertNotIn('no connection test', self.rows['rfc9000.limits.peer-driven-memory']['notes'].lower())
        self.assertIn(crypto_test_ref, self.rows['rfc9000.limits.peer-driven-memory']['tests'])
        self.assertNotIn('| `rfc9000.handshake.crypto-buffering` |', matrix)

        # rfc9001.key-update-error
        ku_row = self.rows['rfc9001.key-update-error']
        self.assertEqual('supported', ku_row['status'], ku_row['notes'])
        self.assertIsNone(ku_row['issue'])
        ku_test_ref = conn_test + '#secondKeyUpdateBeforeFirstIsAcknowledgedClosesWithKeyUpdateError'
        self.assertTrue(declares(conn_test, 'secondKeyUpdateBeforeFirstIsAcknowledgedClosesWithKeyUpdateError'))
        self.assertIn(ku_test_ref, ku_row['tests'])
        self.assertNotIn('no test', ku_row['notes'].lower())
        self.assertNotIn('| `rfc9001.key-update-error` |', matrix)

        # rfc9001.keys.aead-limits
        finish_body = self.java_method_bodies(CONNECTION, 'finishPacket')
        datagram_body = self.java_method_bodies(CONNECTION, 'handleDatagram')
        self.assertRegex(finish_body, r'AEAD_LIMIT_REACHED')
        self.assertRegex(finish_body, r'\baeadLimitReached\s*=\s*true')
        self.assertRegex(finish_body, r'state\s*=\s*State\.CLOSED')
        self.assertRegex(datagram_body, r'\baeadLimitReached\b')
        aead_row = self.rows['rfc9001.keys.aead-limits']
        self.assertEqual('supported', aead_row['status'], aead_row['notes'])
        self.assertIsNone(aead_row['issue'])
        for ref in (
            CONNECTION + '#aeadLimitReached',
            CONNECTION + '#finishPacket',
            CONNECTION + '#handleDatagram',
        ):
            self.assertIn(ref, aead_row['implementation'])
        aead_test_ref = conn_test + '#forgedPacketsPastAeadIntegrityLimitCloseWithAeadLimitReached'
        self.assertTrue(declares(conn_test, 'forgedPacketsPastAeadIntegrityLimitCloseWithAeadLimitReached'))
        self.assertIn(aead_test_ref, aead_row['tests'])
        self.assertNotIn('no test', aead_row['notes'].lower())
        self.assertNotIn('| `rfc9001.keys.aead-limits` |', matrix)

        # rfc9002.pto (companion 1-RTT Handshake-PTO probe)
        timeout_body = self.java_method_body(CONNECTION, 'handleTimeout')
        self.assertRegex(timeout_body, r'handshakeAdded\s*>\s*1')
        pto_row = self.rows['rfc9002.pto']
        self.assertEqual('supported', pto_row['status'])
        self.assertIn(CONNECTION + '#handleTimeout', pto_row['implementation'])
        for method in (
            'clientRebindPortBeforeHandshakeConfirmedRecoversFromHandshakePtoDeadlock',
            'handshakePtoInEstablishedBeforeConfirmationCapsAtTwoDatagrams',
        ):
            self.assertTrue(declares(mig_test, method), method)
            self.assertIn('%s#%s' % (mig_test, method), pto_row['tests'])

    def test_release_gate_require_resolved_blocks_only_the_11_remaining_gaps(self):
        cov_path = ROOT / coverage.DEFAULT_COVERAGE
        digest = hashlib.sha256(cov_path.read_bytes()).hexdigest()
        gate = release.Gate({}, ROOT, require_resolved=True)
        gate.check_coverage({'path': coverage.DEFAULT_COVERAGE, 'sha256': digest}, [258])
        expected_unresolved = sorted([
            "unresolved: coverage row 'vn.v2.version-information' (MUST) is partial (issue #258)",
            *(
                "unresolved: coverage row %r (promised-optional) is unverified (issue #258)" % row_id
                for row_id in (
                    'runner.amplificationlimit',
                    'runner.blackhole',
                    'runner.handshakecorruption',
                    'runner.handshakeloss',
                    'runner.longrtt',
                    'runner.multiplexing',
                    'runner.rebind-addr',
                    'runner.rebind-port',
                    'runner.transfercorruption',
                    'runner.transferloss',
                )
            ),
        ])
        self.assertEqual(11, len(expected_unresolved))
        self.assertEqual(expected_unresolved, sorted(gate.problems))
        self.assertEqual('partial', self.rows['vn.v2.version-information']['status'])
        self.assertEqual(258, self.rows['vn.v2.version-information']['issue'])
        self.assertEqual('unverified', self.rows['rfc9000.packets.spin-bit']['status'])
        self.assertIsNone(self.rows['rfc9000.packets.spin-bit']['issue'])
        self.assertEqual('unsupported', self.rows['streams.priority.rfc9218-scheduling']['status'])
        self.assertEqual('supported', self.rows['ecn.sans-io']['status'])
        for closed_id in (
            'rfc9000.address-validation.retry',
            'rfc9000.handshake.crypto-buffering',
            'rfc9000.streams.state-errors',
            'rfc9001.key-update-error',
            'rfc9001.keys.aead-limits',
            'vn.client.vn-packet',
        ):
            with self.subTest(closed=closed_id):
                self.assertEqual('supported', self.rows[closed_id]['status'])
                self.assertIsNone(self.rows[closed_id]['issue'])
                self.assertFalse(any(closed_id in p for p in gate.problems), gate.problems)

    def test_breaking_a_post252_test_reference_makes_check_quic_coverage_fail(self):
        committed = coverage.load(ROOT / coverage.DEFAULT_COVERAGE)
        post252_refs = (
            (
                'rfc9000.address-validation.retry',
                QUIC_TEST + 'connection/CompatibleVersionNegotiationTest.java'
                '#forgedVersion2RetryWithValidV2TagIsDiscardedByVersion1Client',
            ),
            (
                'rfc9000.handshake.crypto-buffering',
                QUIC_TEST + 'connection/ConnectionTest.java'
                '#outOfOrderCryptoPastBufferLimitClosesWithCryptoBufferExceeded',
            ),
            (
                'rfc9000.streams.state-errors',
                QUIC_TEST + 'connection/ConnectionTest.java'
                '#stopSendingInReadyOrSendTransmitsResetStreamWithoutApplicationReset',
            ),
            (
                'rfc9001.key-update-error',
                QUIC_TEST + 'connection/ConnectionTest.java'
                '#secondKeyUpdateBeforeFirstIsAcknowledgedClosesWithKeyUpdateError',
            ),
            (
                'rfc9001.keys.aead-limits',
                QUIC_TEST + 'connection/ConnectionTest.java'
                '#forgedPacketsPastAeadIntegrityLimitCloseWithAeadLimitReached',
            ),
            (
                'vn.client.vn-packet',
                QUIC_TEST + 'connection/CompatibleVersionNegotiationTest.java'
                '#versionNegotiationAfterValidRetryIsIgnored',
            ),
        )
        with tempfile.TemporaryDirectory() as directory:
            for row_id, ref in post252_refs:
                with self.subTest(row=row_id):
                    mutated = copy.deepcopy(committed)
                    target = next(r for r in mutated['rows'] if r['id'] == row_id)
                    self.assertIn(ref, target['tests'])
                    broken_ref = ref + 'Missing'
                    target['tests'] = [broken_ref if t == ref else t for t in target['tests']]
                    broken_path = Path(directory) / ('%s.json' % row_id)
                    broken_path.write_text(json.dumps(mutated, indent=2) + '\n', encoding='utf-8')
                    out = io.StringIO()
                    with contextlib.redirect_stdout(out):
                        rc = coverage.main(['--root', str(ROOT), '--coverage', str(broken_path)])
                    self.assertEqual(1, rc, out.getvalue())
                    self.assertIn(broken_ref, out.getvalue())
                    self.assertIn('is not declared in', out.getvalue())
                    self.assertIn(', 1 problem(s)', out.getvalue())


if __name__ == '__main__':
    unittest.main()
